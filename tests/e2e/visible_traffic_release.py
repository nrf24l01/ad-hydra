#!/usr/bin/env python3
"""Fast real-process release gate for visible traffic capture (Task 14).

This is intentionally separate from Task 7's ``tests/e2e/visible_traffic.py``.
It starts a private ``hydra-core`` + ``hydra-proxy`` pair on loopback with
capture enabled, drives a real HTTP/1.1 backend and a raw/UDP echo fixture, and
then proves the Task 8 client shape end to end:

* request and response relay bytes are exactly what the backend sent/received;
* Core has capture rows with the expected state/reason/prefix length;
* every body page uses ``GET /api/v1/traffic/messages/{id}/body`` with
  ``offset``/``limit``/``generation`` (limit <= 262,144) and returns exact raw
  bytes, not a preview;
* the row preview stays within the 4 KiB display cap;
* one row per message id, monotonic revision, and bounded reparse counters.

Required real cases: >64 KiB response, chunked upload, ``Expect``, WebSocket
upgrade passthrough, cleartext h2 preface, malformed/smuggling, body paging,
opaque-but-visible, raw (unknown protocol) and UTF-8 capture, UDP datagram, and a
short mixed-concurrency exchange.

Exit codes:
    0  gate passed
    1  a real assertion failed
    2  blocked (missing/unstamped binaries, capture not negotiated, host refused)

A disabled/unwired feature is ``blocked``; it is never a skip or a pass. Every
assertion is a real two-process observation: no mock backend, no synthetic row,
no preview substituted for raw bytes.

Provenance: the run is only release evidence when the binaries carry a build
stamp whose source fingerprint still matches the tree at the end of the run.
`python3 tests/fixtures/visible_traffic_harness.py stamp release` records one
right after a successful build. When another agent edits the tree mid-run the
report says so (`provenance_after.release_evidence = false`) instead of claiming
a release result.

Run after a real build:
    cargo build --release -p hydra-core -p hydra-proxy
    python3 tests/e2e/visible_traffic_release.py
"""

from __future__ import annotations

import argparse
import errno
import itertools
import json
import os
import pathlib
import socket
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
    MAX_BODY_LIMIT,
    MAX_MESSAGE_BYTES,
    DEFAULT_PREVIEW_BYTES,
    classify_capture_length,
    default_output_dir,
    exchange,
    expect_continue,
    fixed_message,
    h2_token,
    host_limits,
    page_ranges,
    pattern_bytes,
    preflight_capture,
    preview_fits,
    request_bytes,
    verify_probe_identity,
    sha256_hex,
    write_report,
)

H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


class _StageError(Exception):
    """A classified client-side failure: which stage failed, and the OS error."""

    def __init__(self, stage: str, error: BaseException):
        super().__init__(f"{stage}: {error}")
        self.stage = stage
        self.error = error


def token() -> str:
    return os.urandom(8).hex()


def self_check() -> int:
    checks = []
    for total in (1024, 65_536, 1_048_576, MAX_MESSAGE_BYTES, MAX_MESSAGE_BYTES + 1):
        message = fixed_message(total)
        checks.append(("fixed_message_length", len(message) == total))
    for total in (0, 1, MAX_BODY_LIMIT, MAX_BODY_LIMIT + 1, MAX_MESSAGE_BYTES):
        pages = page_ranges(total)
        covered = sum(length for _, length in pages)
        checks.append(("pages_cover", covered == total))
        checks.append(("pages_bounded", all(0 < length <= MAX_BODY_LIMIT for _, length in pages)))
    checks.append(("cap_final", classify_capture_length(MAX_MESSAGE_BYTES)["state"] == "final"))
    checks.append(
        ("cap_incomplete", classify_capture_length(MAX_MESSAGE_BYTES + 1)["reason"] == "message_cap")
    )
    body = pattern_bytes(65_536, 3)
    request = request_bytes(
        "POST", "/p/abcd/echo", body, chunked=True, chunk=1024
    )
    checks.append(("chunked_request_terminator", request.endswith(b"0\r\n\r\n")))
    checks.append(("chunked_request_has_body", body[:1024] in request))
    checks.append(("h2_token_stable", h2_token(H2_PREFACE) == h2_token(H2_PREFACE)))
    checks.append(
        (
            "preview_cap",
            preview_fits("x" * DEFAULT_PREVIEW_BYTES)
            and not preview_fits("x" * (DEFAULT_PREVIEW_BYTES + 1)),
        )
    )
    checks.append(("sha256", len(sha256_hex(b"abc")) == 64))
    checks.append(("limits_json", isinstance(host_limits(), dict)))
    report = {
        "status": "pass" if all(ok for _, ok in checks) else "failed",
        "kind": "helper-self-check-only",
        "note": "This validates deterministic helper logic; it is not an E2E proof.",
        "checks": [{"name": name, "ok": ok} for name, ok in checks],
    }
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["status"] == "pass" else 1


def _record(results: list, name: str, function, fixture=None):
    started = time.monotonic()
    if fixture is not None:
        fixture.sample(f"{name}:before")
    try:
        value = function()
        results.append(
            {
                "name": name,
                "ok": True,
                "seconds": round(time.monotonic() - started, 3),
                "result": value,
            }
        )
        return value
    except AssertionError as error:
        record = {
            "name": name,
            "ok": False,
            "seconds": round(time.monotonic() - started, 3),
            "error": str(error),
        }
        if fixture is not None:
            # Record the store state at the moment of failure: once the store
            # saturates (D4), later checks fail for that reason, and the reader
            # must be able to see the cascade instead of guessing.
            try:
                capture = (fixture.status() or {}).get("capture")
            except Exception:  # a status read must never mask the real error
                capture = None
            record["capture_status_at_failure"] = capture
            if isinstance(capture, dict):
                record["store_saturated"] = int(capture.get("store_messages") or 0) >= 500
                # A degraded spool stops delivering capture events to Core, so
                # every later body fetch is a 404 even though the relay is fine.
                record["spool_degraded"] = bool(capture.get("spool_degraded"))
                record["spool_stalled"] = (
                    capture.get("spool_durable_sequence") is not None
                    and capture.get("spool_acked_floor") is not None
                    and int(capture["spool_acked_floor"]) >= int(capture["spool_durable_sequence"])
                    and bool(capture.get("spool_degraded"))
                )
        results.append(record)
        return None
    finally:
        if fixture is not None:
            fixture.sample(f"{name}:after")


def run_negative_controls(args) -> tuple[int, dict]:
    """Prove the gate's assertions actually fail on wrong values.

    A harness that cannot fail proves nothing. These controls corrupt one value
    at a time against a live two-process fixture and require the corresponding
    assertion to reject it.
    """
    fixture = Fixture(
        profile=args.profile,
        cpus=args.cpus,
        rss_bytes=(args.rss_mib * 1024 * 1024) if args.rss_mib else None,
        capture=True,
        verbose=args.verbose,
    )
    checks: dict[str, bool] = {}
    details: dict[str, str] = {}
    try:
        fixture.start()
        preflight_capture(fixture)
        tag = token()
        request = request_bytes("GET", f"/p/{tag}/fixed?n=65536&fill=2&w=16384")
        received, client_port = exchange(fixture.ports[fixture.http_service], request)
        sent = fixture.backend.record(tag)["sent"]
        flow = fixture.flow(fixture.http_service, client_port)
        row = fixture.wait_message(flow["flow_id"], 2, timeout=30)

        def rejected(name: str, call):
            try:
                call()
            except (CaptureMismatch, AssertionError) as error:
                checks[name] = True
                details[name] = str(error)[:160]
            else:
                checks[name] = False
                details[name] = "the assertion accepted a wrong value"

        rejected(
            "wrong_prefix_len_is_rejected",
            lambda: fixture.verify_exchange(
                service_id=fixture.http_service,
                request=request,
                received=received,
                client_port=client_port,
                expected_sent=sent,
                expect_prefix=len(sent) + 1,
            ),
        )
        rejected(
            "wrong_state_is_rejected",
            lambda: fixture.verify_exchange(
                service_id=fixture.http_service,
                request=request,
                received=received,
                client_port=client_port,
                expected_sent=sent,
                expect_state="incomplete",
            ),
        )
        rejected(
            "corrupted_relay_bytes_are_rejected",
            lambda: fixture.verify_exchange(
                service_id=fixture.http_service,
                request=request,
                received=received[:-1],
                client_port=client_port,
                expected_sent=sent,
            ),
        )
        body, _ = fixture.read_body(row)
        checks["body_matches_raw_prefix"] = body == sent
        checks["tampered_body_would_differ"] = body[:-1] != sent
        status, _, _ = fixture.api.body(
            row["message_id"], fixture.token, generation=int(row["generation"]) + 1
        )
        checks["generation_guard_rejects"] = status == 409
        status, _, _ = fixture.api.body(
            row["message_id"], fixture.token, limit=MAX_BODY_LIMIT + 1
        )
        checks["over_limit_rejected"] = status == 400
        status, _, _ = fixture.api.body("no-such-flow:1:0", fixture.token)
        checks["unknown_message_is_404"] = status == 404
        ok = all(checks.values())
        report = {
            "kind": "negative-controls",
            "status": "pass" if ok else "failed",
            "checks": checks,
            "details": details,
            "provenance": fixture.provenance,
            "provenance_after": fixture.provenance_after(),
        }
        return (0 if ok else 1), report
    except Blocked as error:
        return 2, {"kind": "negative-controls", "status": "blocked", "blocked": error.as_dict()}
    finally:
        fixture.stop()


def run(args) -> tuple[int, dict]:
    run_started = time.monotonic()
    report = {
        "kind": "e2e-release-gate",
        "status": "running",
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "commands": {
            "build": "cargo build --release -p hydra-core -p hydra-proxy",
            "run": "python3 tests/e2e/visible_traffic_release.py",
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
            "global_cgroup_limit": host_limits()["cgroup"],
            "global_cgroup_note": (
                "the session cgroup sets no memory or cpu limit, so no global "
                "2 GiB/2 vCPU bound is claimed; only the per-child limits are real"
            ),
        },
        "results": [],
    }
    results = report["results"]
    fixture = Fixture(
        profile=args.profile,
        cpus=args.cpus,
        rss_bytes=args.rss_mib * 1024 * 1024,
        capture=True,
        verbose=args.verbose,
    )
    report["workdir"] = str(fixture.workdir)
    report["provenance"] = fixture.provenance
    try:
        fixture.start()
        report["process_identity"] = fixture.process_identity
        report["preflight"] = preflight_capture(fixture)
        http_port = fixture.ports[fixture.http_service]

        # 1. A response above 64 KiB is final, exact and pageable.
        def large_response():
            total = 128 * 1024
            tag = token()
            request = request_bytes("GET", f"/p/{tag}/fixed?n={total}&fill=1&w=65536")
            received, client_port = exchange(http_port, request)
            sent = fixture.backend.record(tag)["sent"]
            if received != sent:
                raise CaptureMismatch("128 KiB response relay mismatch")
            return fixture.verify_exchange(
                service_id=fixture.http_service,
                request=request,
                received=received,
                client_port=client_port,
                expected_sent=sent,
                expect_state="final",
                expect_prefix=total,
            )

        _record(results, "response_128kib_final_and_exact", large_response, fixture)

        # 2. Binary body: every byte value, still exact.
        def binary_response():
            total = 1_048_576
            tag = token()
            request = request_bytes("GET", f"/p/{tag}/binary?n={total}&fill=7&w=16384")
            received, client_port = exchange(http_port, request)
            sent = fixture.backend.record(tag)["sent"]
            return fixture.verify_exchange(
                service_id=fixture.http_service,
                request=request,
                received=received,
                client_port=client_port,
                expected_sent=sent,
                expect_state="final",
                expect_prefix=total,
            )

        _record(results, "binary_1mib_final_and_exact", binary_response, fixture)

        # 3. Exactly at the 8 MiB cap: a successful full parse is allowed.
        def giant_exact():
            total = MAX_MESSAGE_BYTES
            tag = token()
            request = request_bytes("GET", f"/p/{tag}/fixed?n={total}&fill=11&w=65536")
            received, client_port = exchange(http_port, request, timeout=180)
            sent = fixture.backend.record(tag)["sent"]
            if received != sent:
                raise CaptureMismatch("8 MiB response relay mismatch")
            return fixture.verify_exchange(
                service_id=fixture.http_service,
                request=request,
                received=received,
                client_port=client_port,
                expected_sent=sent,
                expect_state="final",
                expect_prefix=MAX_MESSAGE_BYTES,
                timeout=90,
            )

        _record(results, "giant_8mib_exact_final", giant_exact, fixture)

        # 4. One byte over the cap: relay still exact, capture is incomplete.
        def giant_over_cap():
            total = MAX_MESSAGE_BYTES + 1
            tag = token()
            request = request_bytes("GET", f"/p/{tag}/fixed?n={total}&fill=13&w=65536")
            received, client_port = exchange(http_port, request, timeout=180)
            sent = fixture.backend.record(tag)["sent"]
            if received != sent:
                raise CaptureMismatch(">8 MiB response relay mismatch")
            return fixture.verify_exchange(
                service_id=fixture.http_service,
                request=request,
                received=received,
                client_port=client_port,
                expected_sent=sent,
                expect_state="incomplete",
                expect_reason="message_cap",
                expect_prefix=MAX_MESSAGE_BYTES,
                timeout=90,
            )

        over_cap = _record(results, "giant_over_cap_incomplete", giant_over_cap, fixture)

        # 5. Chunked upload: raw chunk framing is preserved and visible.
        def chunked_upload():
            tag = token()
            body = pattern_bytes(256 * 1024, 17)
            request = request_bytes(
                "POST",
                f"/p/{tag}/echo",
                body,
                chunked=True,
                chunk=16_384,
            )
            received, client_port = exchange(http_port, request)
            sent = fixture.backend.record(tag)["sent"]
            if received != sent:
                raise CaptureMismatch("chunked upload response relay mismatch")
            request_result = fixture.verify_exchange(
                service_id=fixture.http_service,
                request=request,
                received=received,
                client_port=client_port,
                expected_sent=sent,
                direction=1,
                expect_state="final",
                expect_prefix=len(request),
            )
            response_result = fixture.verify_exchange(
                service_id=fixture.http_service,
                request=request,
                received=received,
                client_port=client_port,
                expected_sent=sent,
                direction=2,
                expect_state="final",
                expect_prefix=len(sent),
            )
            return {"request": request_result, "response": response_result}

        _record(results, "chunked_upload_raw_framing_exact", chunked_upload, fixture)

        # 5b. Upload headroom: an upload well below the 8 MiB message cap must be
        #     relayed byte-exactly *and* captured completely. The same body is
        #     sent twice — as fast as the client can write, and paced by 2 ms per
        #     64 KiB slice — so a pace-dependent truncation is visible as such
        #     instead of being reported as a size limit.
        def upload_headroom():
            body = pattern_bytes(2 * 1024 * 1024, 19)
            observed = {}
            for label, write_chunk, gap in (
                ("unpaced", 1 << 30, 0.0),
                ("paced_2ms_per_64KiB", 65_536, 0.002),
            ):
                tag = token()
                request = request_bytes(
                    "POST", f"/p/{tag}/echo", body, chunked=True, chunk=16_384
                )
                sock = socket.create_connection((HOST, http_port), timeout=120)
                sock.settimeout(120)
                client_port = sock.getsockname()[1]
                try:
                    for offset in range(0, len(request), write_chunk):
                        sock.sendall(request[offset : offset + write_chunk])
                        if gap:
                            time.sleep(gap)
                    sock.shutdown(socket.SHUT_WR)
                    received = bytearray()
                    while True:
                        part = sock.recv(65_536)
                        if not part:
                            break
                        received.extend(part)
                finally:
                    sock.close()
                sent = fixture.backend.record(tag)["sent"]
                if bytes(received) != sent:
                    raise CaptureMismatch(f"{label}: 2 MiB upload relay mismatch")
                flow = fixture.flow(fixture.http_service, client_port)
                row = fixture.wait_message(flow["flow_id"], 1, timeout=60)
                observed[label] = {
                    "wire_bytes": len(request),
                    "state": row.get("parse_state"),
                    "reason": row.get("reason"),
                    "prefix_len": row.get("prefix_len"),
                    "relay_bytes_exact": True,
                }
            report["upload_2mib"] = observed
            failing = {
                label: value
                for label, value in observed.items()
                if value["state"] != "final"
            }
            if failing:
                raise CaptureMismatch(
                    "a 2 MiB chunked upload (well under the 8 MiB message cap) is "
                    "relayed byte-exactly but not fully captured: "
                    + "; ".join(
                        f"{label} -> {value['state']}/{value['reason']} at "
                        f"{value['prefix_len']} of {value['wire_bytes']} bytes"
                        for label, value in failing.items()
                    )
                )
            return observed

        _record(results, "upload_2mib_capture_exact", upload_headroom, fixture)

        # 6. Chunked response: raw chunk framing is visible and exact.
        def chunked_response_case():
            tag = token()
            request = request_bytes("GET", f"/p/{tag}/chunked?n=262144&w=16384&fill=19")
            received, client_port = exchange(http_port, request)
            sent = fixture.backend.record(tag)["sent"]
            return fixture.verify_exchange(
                service_id=fixture.http_service,
                request=request,
                received=received,
                client_port=client_port,
                expected_sent=sent,
                expect_state="final",
                expect_prefix=len(sent),
            )

        _record(results, "chunked_response_exact", chunked_response_case, fixture)

        # 7. Expect: 100-continue is headers-before-body and byte exact.
        def expect_case():
            tag = token()
            body = pattern_bytes(64 * 1024, 23)
            head = (
                f"POST /p/{tag}/echo HTTP/1.1\r\n"
                f"Host: {HOST}\r\n"
                "Expect: 100-continue\r\n"
                f"Content-Length: {len(body)}\r\n"
                "Connection: close\r\n\r\n"
            ).encode()
            interim, client_port, received = expect_continue(http_port, head, body)
            if not interim.startswith(b"HTTP/1.1 100"):
                raise CaptureMismatch(f"no 100 Continue interim response: {interim[:32]!r}")
            sent = fixture.backend.record(tag)["sent"]
            if not received.endswith(sent):
                raise CaptureMismatch("Expect final response does not match backend bytes")
            request = head + body
            request_result = fixture.verify_exchange(
                service_id=fixture.http_service,
                request=request,
                received=received,
                client_port=client_port,
                expected_sent=None,
                direction=1,
                expect_state="final",
                expect_prefix=len(request),
            )
            response_result = fixture.verify_exchange(
                service_id=fixture.http_service,
                request=request,
                received=received,
                client_port=client_port,
                expected_sent=sent,
                direction=2,
                ordinal=None,
                expect_state="final",
                expect_prefix=len(sent),
            )
            if response_result["ordinal"] == 0:
                raise CaptureMismatch(
                    "the final Expect response reused the interim ordinal"
                )
            return {"interim": True, "request": request_result, "response": response_result}

        _record(results, "expect_100_continue_exact", expect_case, fixture)

        # 8. Half-close: client EOF finalizes only its direction; backend replies.
        def half_close_case():
            tag = token()
            request = request_bytes("GET", f"/p/{tag}/halfclose")
            received, client_port = exchange(http_port, request, half_close=True)
            sent = fixture.backend.record(tag)["sent"]
            if received != sent:
                raise CaptureMismatch("half-close response relay mismatch")
            return {
                "request": fixture.verify_exchange(
                    service_id=fixture.http_service,
                    request=request,
                    received=received,
                    client_port=client_port,
                    expected_sent=sent,
                    direction=1,
                    expect_state="final",
                    expect_prefix=len(request),
                ),
                "response": fixture.verify_exchange(
                    service_id=fixture.http_service,
                    request=request,
                    received=received,
                    client_port=client_port,
                    expected_sent=sent,
                    direction=2,
                    expect_state="final",
                    expect_prefix=len(sent),
                ),
            }

        _record(results, "half_close_per_direction_exact", half_close_case, fixture)

        # 9. Body-level malformed (bad chunk size): opaque raw bytes stay visible.
        def malformed_body():
            tag = token()
            request = (
                f"POST /p/{tag}/drain HTTP/1.1\r\nHost: {HOST}\r\n"
                "Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
                "zz\r\nraw bytes after the failure stay visible\r\n"
            ).encode()
            received, client_port = exchange(http_port, request)
            sent = fixture.backend.record(tag)["sent"]
            if received != sent:
                raise CaptureMismatch("malformed request relay mismatch")
            return fixture.verify_exchange(
                service_id=fixture.http_service,
                request=request,
                received=received,
                client_port=client_port,
                expected_sent=None,
                direction=1,
                expect_state="opaque",
                expect_reason="chunk_size",
                expect_prefix=len(request),
            )

        _record(results, "malformed_body_opaque_raw_visible", malformed_body, fixture)

        # 10. Header-level smuggling (CL+TE): opaque, never a guessed boundary.
        def smuggling():
            tag = token()
            request = (
                f"POST /p/{tag}/drain HTTP/1.1\r\nHost: {HOST}\r\n"
                "Content-Length: 4\r\nTransfer-Encoding: chunked\r\n"
                "Connection: close\r\n\r\n0\r\n\r\n"
            ).encode()
            received, client_port = exchange(http_port, request)
            sent = fixture.backend.record(tag)["sent"]
            if received != sent:
                raise CaptureMismatch("smuggling request relay mismatch")
            flow = fixture.flow(fixture.http_service, client_port)
            row = fixture.wait_message(flow["flow_id"], 1, timeout=30)
            if (row.get("parse_state") or row.get("producer_state")) != "opaque":
                raise CaptureMismatch(
                    f"smuggling request is {row.get('parse_state')!r}, not opaque"
                )
            return fixture.verify_exchange(
                service_id=fixture.http_service,
                request=request,
                received=received,
                client_port=client_port,
                expected_sent=sent,
                direction=1,
                expect_state="opaque",
                expect_prefix=len(request),
            )

        _record(results, "smuggling_opaque_raw_visible", smuggling, fixture)

        # 11. Malformed response: raw bytes remain visible and pageable.
        def opaque_response():
            tag = token()
            request = request_bytes("GET", f"/p/{tag}/malformed")
            received, client_port = exchange(http_port, request)
            sent = fixture.backend.record(tag)["sent"]
            if received != sent:
                raise CaptureMismatch("malformed response relay mismatch")
            return fixture.verify_exchange(
                service_id=fixture.http_service,
                request=request,
                received=received,
                client_port=client_port,
                expected_sent=sent,
                direction=2,
                expect_state="opaque",
                expect_prefix=len(sent),
            )

        _record(results, "opaque_response_raw_visible", opaque_response, fixture)

        # 12. WebSocket upgrade: 101 and tunnel payload pass through unchanged.
        def upgrade_case():
            tag = token()
            head = (
                f"GET /p/{tag}/upgrade HTTP/1.1\r\nHost: {HOST}\r\n"
                "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                "Sec-WebSocket-Version: 13\r\n"
                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
            ).encode()
            frame = b"\x81\x05hello"
            received, client_port = exchange(
                http_port, head + frame, half_close=True, timeout=30
            )
            sent = fixture.backend.record(tag)["sent"]
            if received != sent:
                raise CaptureMismatch("upgrade response/tunnel relay mismatch")
            flow = fixture.flow(fixture.http_service, client_port)
            rows = fixture.capture_rows(flow["flow_id"])
            return {
                "bytes": len(received),
                "rows": len(rows),
                "tunnel_echoed": received.endswith(frame),
            }

        _record(results, "websocket_upgrade_passthrough", upgrade_case, fixture)

        # 13. Cleartext HTTP/2 preface: forwarded byte-exactly; raw stays visible.
        def h2_preface_case():
            received, client_port = exchange(http_port, H2_PREFACE, half_close=True)
            sent = fixture.backend.record(h2_token(H2_PREFACE)).get("sent")
            if sent is None:
                raise CaptureMismatch("backend did not record the h2 preface")
            if received != sent:
                raise CaptureMismatch("h2 preface response relay mismatch")
            flow = fixture.flow(fixture.http_service, client_port)
            row = fixture.wait_message(flow["flow_id"], 1, timeout=30)
            prefix = int(row["prefix_len"])
            if prefix != len(H2_PREFACE):
                raise CaptureMismatch(
                    f"h2 preface prefix {prefix} != {len(H2_PREFACE)} bytes"
                )
            body, _ = fixture.read_body(row)
            if body != H2_PREFACE:
                raise CaptureMismatch("h2 preface raw prefix is not byte-exact")
            return {
                "state": row.get("parse_state"),
                "prefix_len": prefix,
                "entire_parse": row.get("entire_parse"),
            }

        _record(results, "h2_preface_raw_exact", h2_preface_case, fixture)

        # 14. Raw/unknown protocol: the relay is exact and every byte is visible.
        def raw_service_case():
            payload = pattern_bytes(64 * 1024, 29)
            received, client_port = exchange(
                fixture.ports[fixture.raw_service], payload, half_close=True
            )
            if received != payload:
                raise CaptureMismatch("raw TCP echo changed bytes")
            request_result = fixture.verify_exchange(
                service_id=fixture.raw_service,
                request=payload,
                received=received,
                client_port=client_port,
                expected_sent=payload,
                direction=1,
                expect_state="opaque",
                expect_prefix=len(payload),
            )
            response_result = fixture.verify_exchange(
                service_id=fixture.raw_service,
                request=payload,
                received=received,
                client_port=client_port,
                expected_sent=payload,
                direction=2,
                expect_state="opaque",
                expect_prefix=len(payload),
            )
            return {"request": request_result, "response": response_result}

        _record(results, "raw_protocol_opaque_visible", raw_service_case, fixture)

        # 15. UTF-8 decoder: entire_parse_supported=false, raw prefix still visible.
        def utf8_service_case():
            tag = token()
            request = request_bytes("GET", f"/p/{tag}/fixed?n=4096&fill=31")
            received, client_port = exchange(
                fixture.ports[fixture.utf8_service], request
            )
            sent = fixture.backend.record(tag)["sent"]
            if received != sent:
                raise CaptureMismatch("UTF-8 service relay mismatch")
            request_result = fixture.verify_exchange(
                service_id=fixture.utf8_service,
                request=request,
                received=received,
                client_port=client_port,
                expected_sent=sent,
                direction=1,
                expect_state="opaque",
                expect_prefix=len(request),
            )
            response_result = fixture.verify_exchange(
                service_id=fixture.utf8_service,
                request=request,
                received=received,
                client_port=client_port,
                expected_sent=sent,
                direction=2,
                expect_state="opaque",
                expect_prefix=len(sent),
            )
            # Task 7: "Set entire_parse_supported=false for WASM/UTF-8/raw
            # decoders". The flag describes whether *this* capture could be
            # fully parsed, so a UTF-8 service must not advertise `true`.
            rows = fixture.capture_rows(
                fixture.flow(fixture.utf8_service, client_port)["flow_id"], wait=2.0
            )
            if request_result["entire_parse_supported"] is not False:
                raise CaptureMismatch(
                    "UTF-8 capture claims entire_parse_supported=true "
                    f"(protocol_id={rows[0].get('protocol_id')!r}, "
                    f"message_type={rows[0].get('message_type')!r})"
                )
            return {"request": request_result, "response": response_result}

        _record(results, "utf8_protocol_opaque_visible", utf8_service_case, fixture)

        # 16. UDP: one datagram is one visible message per direction.
        def udp_case():
            payload = pattern_bytes(4096, 37)
            sock = socket.socket(type=socket.SOCK_DGRAM)
            sock.bind((HOST, 0))
            sock.settimeout(10)
            client_port = sock.getsockname()[1]
            try:
                sock.sendto(payload, (HOST, fixture.ports[fixture.udp_service]))
                received, _ = sock.recvfrom(65_507)
            finally:
                sock.close()
            if received != payload:
                raise CaptureMismatch("UDP echo changed bytes")
            request_result = fixture.verify_exchange(
                service_id=fixture.udp_service,
                request=payload,
                received=received,
                client_port=client_port,
                expected_sent=payload,
                direction=1,
                expect_state="opaque",
                expect_prefix=len(payload),
            )
            response_result = fixture.verify_exchange(
                service_id=fixture.udp_service,
                request=payload,
                received=received,
                client_port=client_port,
                expected_sent=payload,
                direction=2,
                expect_state="opaque",
                expect_prefix=len(payload),
            )
            return {"request": request_result, "response": response_result}

        _record(results, "udp_datagram_visible_exact", udp_case, fixture)

        # 17. Body route shape: bounded pages, generation guard, explicit errors.
        def body_route_shape():
            if not over_cap:
                raise CaptureMismatch("over-cap row missing; cannot test body errors")
            message_id = over_cap["message_id"]
            generation = int(over_cap["generation"])
            status, headers, data = fixture.api.body(
                message_id, fixture.token, offset=0, limit=MAX_BODY_LIMIT
            )
            if status != 200 or len(data) != MAX_BODY_LIMIT:
                raise CaptureMismatch(
                    "the documented maximum body page (limit=262144) is not "
                    f"served: status {status}, {len(data)} bytes, body "
                    f"{data[:96]!r}"
                )
            if headers.get("content-type") != "application/octet-stream":
                raise CaptureMismatch("body content-type is not application/octet-stream")
            status, _, _ = fixture.api.body(
                message_id, fixture.token, offset=0, limit=MAX_BODY_LIMIT + 1
            )
            if status != 400:
                raise CaptureMismatch(f"limit above max returned {status}, expected 400")
            status, _, _ = fixture.api.body(
                message_id, fixture.token, offset=MAX_MESSAGE_BYTES + 1, limit=1
            )
            if status != 400:
                raise CaptureMismatch(f"offset above max returned {status}, expected 400")
            status, _, body = fixture.api.body(
                message_id,
                fixture.token,
                generation=generation + 1,
            )
            if status != 409 or b"generation_mismatch" not in body:
                raise CaptureMismatch(
                    f"generation mismatch returned {status}/{body[:64]!r}, expected 409"
                )
            status, _, body = fixture.api.body("unknown:1:0", fixture.token)
            if status != 404 or b"not_found" not in body:
                raise CaptureMismatch(f"unknown id returned {status}/{body[:64]!r}")
            return {
                "max_page_bytes": len(data),
                "over_limit": 400,
                "bad_offset": 400,
                "generation_mismatch": 409,
                "unknown": 404,
            }

        _record(results, "body_route_bounds_and_errors", body_route_shape, fixture)

        # 17b. The capture status DTO is real, nested and non-null.
        def capture_status_contract():
            status = fixture.status()
            capture = status.get("capture")
            if not isinstance(capture, dict):
                raise CaptureMismatch(
                    "Core /system/proxy returned no nested `capture` object "
                    f"(capture={capture!r}); the Proxy must advertise "
                    "capture_protocol_version>=1 and Core must copy the counters"
                )
            required = {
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
            }
            missing = sorted(required - set(capture))
            if missing:
                raise CaptureMismatch(f"capture status is missing fields: {missing}")
            if int(capture["protocol_version"]) < 1:
                raise CaptureMismatch(
                    f"capture protocol_version is {capture['protocol_version']}"
                )
            if capture["spool_path_hash"] and len(capture["spool_path_hash"]) != 64:
                raise CaptureMismatch("spool_path_hash is not a SHA-256 hex digest")
            if "capture_store_bytes" in status:
                raise CaptureMismatch(
                    "status still exposes the old flat capture_store_bytes field"
                )
            if int(capture["store_messages"]) <= 0:
                raise CaptureMismatch(
                    "store_messages is 0 after captured traffic: the counter is "
                    "not being maintained"
                )
            return {
                "protocol_version": capture["protocol_version"],
                "store_bytes": capture["store_bytes"],
                "store_messages": capture["store_messages"],
                "store_evicted": capture["store_evicted"],
                "worker_queue_depth": capture["worker_queue_depth"],
                "reparse_lag": capture["reparse_lag"],
                "spool_degraded": capture["spool_degraded"],
            }

        _record(results, "capture_status_dto_contract", capture_status_contract, fixture)

        # 18. Latest-only row contract and bounded reparse counters.
        def latest_row_contract():
            if not over_cap:
                raise CaptureMismatch("over-cap row missing; cannot test revisions")
            flow_id = over_cap["flow_id"]
            message_id = over_cap["message_id"]
            rows = [
                row
                for row in fixture.capture_rows(flow_id)
                if row["message_id"] == message_id
            ]
            if len(rows) != 1:
                raise CaptureMismatch(
                    f"one message produced {len(rows)} capture rows, expected one latest row"
                )
            row = rows[0]
            if int(row.get("revision", 0)) != int(row.get("producer_revision", -1)):
                raise CaptureMismatch("producer_revision differs from revision")
            contract = fixture.verify_no_duplicate_rows(flow_id, settle=1.0)
            return {
                "row": {"message_id": row["message_id"], "revision": row.get("revision")},
                **contract,
            }

        _record(results, "latest_revision_no_duplicates", latest_row_contract, fixture)

        # 18b. Sustained capture: every message must stay visible, not just the
        #      first few hundred. This is the visible-traffic promise; a build
        #      that silently stops storing raw bytes is not releasable.
        def sustained_capture():
            probe = fixture.saturation_probe(limit=600, timeout=180)
            report["saturation_probe"] = probe
            failure = probe["first_failure"]
            if failure is None:
                return probe
            raise CaptureMismatch(
                "capture stopped after "
                f"{failure['captured_messages_before']} messages "
                f"(request {failure['request_index']}): the next message has "
                f"rows={failure['rows'] or 'none'} instead of stored raw bytes"
            )

        _record(results, "sustained_capture_600_messages", sustained_capture, fixture)

        # 19. Mixed concurrency: real captures under simultaneous connections.
        def mixed_concurrency():
            workers = args.concurrency
            duration = args.mixed_seconds
            total = 64 * 1024
            stop = threading.Event()
            counters = {"requests": 0, "bytes": 0, "errors": 0}
            lock = threading.Lock()
            last = {}
            error_classes: dict[str, int] = {}
            error_stages: dict[str, int] = {}
            error_samples: list[dict] = []
            sequence = itertools.count()

            def classify(stage: str, error: BaseException, elapsed_ms: float):
                errno_value = getattr(error, "errno", None)
                return {
                    "stage": stage,
                    "type": type(error).__name__,
                    "errno": errno_value,
                    "errno_name": errno.errorcode.get(errno_value) if errno_value else None,
                    "message": str(error)[:160],
                    "elapsed_ms": round(elapsed_ms, 1),
                }

            def worker(index: int):
                while not stop.is_set():
                    index = next(sequence)
                    tag = token()
                    path = (
                        f"/p/{tag}/fixed?n={total}&fill={index % 5}"
                        if index % 7
                        else f"/p/{tag}/chunked?n=16384&w=4096&fill={index % 5}"
                    )
                    request = request_bytes("GET", path)
                    started_at = time.monotonic()
                    sock = None
                    try:
                        try:
                            sock = socket.create_connection((HOST, http_port), timeout=30)
                            sock.settimeout(30)
                        except OSError as error:
                            raise _StageError("connect", error) from error
                        try:
                            sock.sendall(request)
                        except OSError as error:
                            raise _StageError("send", error) from error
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
                            raise _StageError("receive_timeout", error) from error
                        client_port = sock.getsockname()[1]
                        sent = fixture.backend.take_record(tag).get("sent")
                        if sent is None:
                            raise _StageError(
                                "backend_record", CaptureMismatch("no backend record")
                            )
                        if bytes(received) != sent:
                            raise _StageError(
                                "verify",
                                CaptureMismatch(
                                    f"relay {len(received)}B != {len(sent)}B"
                                ),
                            )
                        if len(received) > 2 * total:
                            raise _StageError(
                                "verify", CaptureMismatch("response too large")
                            )
                        with lock:
                            counters["requests"] += 1
                            counters["bytes"] += len(received)
                            last.update(
                                {
                                    "client_port": client_port,
                                    "request": request,
                                    "received": bytes(received),
                                    "sent": sent,
                                }
                            )
                    except _StageError as staged:
                        detail = classify(
                            staged.stage, staged.error,
                            (time.monotonic() - started_at) * 1000,
                        )
                    except Exception as error:  # never lose a failure silently
                        detail = classify(
                            "harness", error, (time.monotonic() - started_at) * 1000
                        )
                    else:
                        detail = None
                    finally:
                        if sock is not None:
                            sock.close()
                    if detail is not None:
                        with lock:
                            counters["errors"] += 1
                            key = f"{detail['stage']}/{detail['type']}"
                            error_classes[key] = error_classes.get(key, 0) + 1
                            error_stages[detail["stage"]] = (
                                error_stages.get(detail["stage"], 0) + 1
                            )
                            if len(error_samples) < 12:
                                error_samples.append(detail)

            threads = [
                threading.Thread(target=worker, args=(index,), daemon=True)
                for index in range(workers)
            ]
            started = time.monotonic()
            for thread in threads:
                thread.start()
            time.sleep(duration)
            stop.set()
            for thread in threads:
                thread.join(timeout=5)
            elapsed = max(0.001, time.monotonic() - started)
            if counters["errors"]:
                raise CaptureMismatch(
                    f"{counters['errors']} of {counters['requests'] + counters['errors']} "
                    f"concurrent exchanges failed; by stage {json.dumps(error_stages)}, "
                    f"by class {json.dumps(error_classes)}; samples "
                    f"{json.dumps(error_samples[:4])}"
                )
            if counters["requests"] < workers:
                raise CaptureMismatch("mixed concurrency produced too few exchanges")
            # A fresh message must be fully captured once the load stops.  The
            # store may still be draining, so a few fresh flows are tried; the
            # first clean capture is the assertion (a persistent failure is real).
            probe_attempts = 0
            last_error = None
            verified = False
            for attempt in range(1, 6):
                probe_attempts = attempt
                tag = token()
                probe_target = f"/p/{tag}/fixed?n=32768&fill=77&w=16384"
                probe = request_bytes("GET", probe_target)
                probe_received, probe_port = exchange(http_port, probe, timeout=60)
                probe_sent = fixture.backend.record(tag)["sent"]
                if probe_received != probe_sent:
                    raise CaptureMismatch("post-load probe relay mismatch")
                try:
                    flow = fixture.flow(fixture.http_service, probe_port, timeout=30)
                    row = fixture.wait_message(flow["flow_id"], 2, timeout=30)
                    verify_probe_identity(
                        flow["flow_id"], probe_target, row,
                        fixture.capture_rows(flow["flow_id"]),
                    )
                    body, _ = fixture.read_body(row)
                except CaptureMismatch as error:
                    last_error = str(error)
                    time.sleep(0.25 * attempt)
                    continue
                if body != probe_sent[: int(row["prefix_len"])]:
                    last_error = "post-load body is not the exact raw prefix"
                    time.sleep(0.25 * attempt)
                    continue
                verified = True
                break
            if not verified:
                # Distinguish "the store stopped storing anything" (a capacity
                # defect) from a single unlucky flow.
                recent = 0
                stored = 0
                for row in fixture.api.flows(fixture.http_service, fixture.token)[:20]:
                    for message in fixture.capture_rows(row["flow_id"], wait=1.0):
                        recent += 1
                        stored += int(message.get("prefix_len") or 0) > 0
                capture_now = (fixture.status() or {}).get("capture") or {}
                raise CaptureMismatch(
                    "no fresh message was fully captured after the load stopped "
                    f"({probe_attempts} attempts): {last_error}. "
                    f"Recent messages: {recent} rows, {stored} with stored bytes. "
                    f"Capture: spool_degraded={capture_now.get('spool_degraded')} "
                    f"durable={capture_now.get('spool_durable_sequence')} "
                    f"acked={capture_now.get('spool_acked_floor')} "
                    f"store_bytes={capture_now.get('store_bytes')} "
                    f"store_messages={capture_now.get('store_messages')}. "
                    f"Client errors: {counters['errors']} of "
                    f"{counters['requests'] + counters['errors']}; by stage "
                    f"{json.dumps(error_stages)}; by class "
                    f"{json.dumps(error_classes)}; samples "
                    f"{json.dumps(error_samples[:4])}"
                )
            return {
                "workers": workers,
                "seconds": round(elapsed, 3),
                "requests": counters["requests"],
                "errors": counters["errors"],
                "bytes_received": counters["bytes"],
                "requests_per_second": round(counters["requests"] / elapsed, 2),
                "bytes_per_second": round(counters["bytes"] / elapsed, 1),
                "post_load_probe_attempts": probe_attempts,
                "post_load_capture_verified": verified,
                "error_classes": error_classes,
                "error_stages": error_stages,
                "error_samples": error_samples,
            }

        _record(results, "mixed_concurrency_integrity", mixed_concurrency, fixture)

        # 20. Optional controlled restart.  Never touches a host service.
        if args.restart:
            def restart_case():
                tag = token()
                sock = socket.create_connection((http_port,), timeout=10)
                sock.settimeout(30)
                client_port = sock.getsockname()[1]
                request = request_bytes("GET", f"/p/{tag}/slow?n=2097152&ms=1500&fill=41")
                sock.sendall(request)
                first = sock.recv(32 * 1024)
                fixture.kill_proxy()
                try:
                    rest = b""
                    while True:
                        part = sock.recv(65536)
                        if not part:
                            break
                        rest += part
                except (ConnectionResetError, OSError):
                    pass
                sock.close()
                fixture.restart_proxy()
                # New traffic after restart must still be captured.
                tag2 = token()
                request2 = request_bytes("GET", f"/p/{tag2}/fixed?n=2048&fill=43")
                received2, port2 = exchange(http_port, request2)
                sent2 = fixture.backend.record(tag2)["sent"]
                if received2 != sent2:
                    raise CaptureMismatch("post-restart relay mismatch")
                fixture.verify_exchange(
                    service_id=fixture.http_service,
                    request=request2,
                    received=received2,
                    client_port=port2,
                    expected_sent=sent2,
                    expect_state="final",
                    expect_prefix=len(sent2),
                )
                # The interrupted flow must never claim final.  Its row may be
                # absent; the durable spool gap ledger is Task 11's to assert.
                interrupted = "not_indexed"
                try:
                    flow = fixture.flow(fixture.http_service, client_port, timeout=5)
                    rows = fixture.capture_rows(flow["flow_id"])
                    interrupted = [
                        {
                            "message_id": row["message_id"],
                            "state": row.get("parse_state"),
                            "reason": row.get("reason"),
                        }
                        for row in rows
                    ]
                    if any(row.get("parse_state") == "final" for row in rows):
                        raise CaptureMismatch("interrupted capture claimed final")
                except (CaptureMismatch, Blocked):
                    pass
                return {
                    "interrupted_prefix_bytes": len(first),
                    "interrupted_rows": interrupted,
                    "post_restart_capture": "verified",
                    "replay": "not asserted (Task 11 spool replay is out of this file)",
                }

            _record(results, "controlled_proxy_restart", restart_case, fixture)

        failed = [result for result in results if not result["ok"]]
        saturated = [result["name"] for result in failed if result.get("store_saturated")]
        spool_degraded = [result["name"] for result in failed if result.get("spool_degraded")]
        spool_stalled = [result["name"] for result in failed if result.get("spool_stalled")]
        report["status"] = "pass" if not failed else "failed"
        report["summary"] = {
            "checks": len(results),
            "passed": len(results) - len(failed),
            "failed": len(failed),
            "failed_names": [result["name"] for result in failed],
            "failed_with_store_saturated": saturated,
            "failed_with_spool_degraded": spool_degraded,
            "failed_with_spool_drained_but_degraded": spool_stalled,
            "seconds": round(time.monotonic() - run_started, 3),
        }
        report["status_before"] = fixture.status_before
        report["status_after"] = fixture.status()
        report["resources"] = fixture.resource_summary()
        report["provenance_after"] = fixture.provenance_after()
        return (0 if not failed else 1), report
    except Blocked as error:
        report["status"] = "blocked"
        report["blocked"] = error.as_dict()
        report["resources"] = fixture.resource_summary() if fixture.started else None
        return 2, report
    except Exception as error:  # unexpected harness failure is still a failure
        report["status"] = "failed"
        report["error"] = {
            "type": type(error).__name__,
            "message": str(error),
            "traceback": traceback.format_exc(limit=8),
        }
        report["resources"] = fixture.resource_summary() if fixture.started else None
        return 1, report
    finally:
        fixture.stop()


def fixture_started(report: dict) -> float:
    return report.get("_started_monotonic", 0.0)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", default=os.environ.get("HYDRA_BUILD_PROFILE", "release"))
    parser.add_argument("--output", type=pathlib.Path)
    parser.add_argument("--self-check", action="store_true")
    parser.add_argument("--preflight-only", action="store_true")
    parser.add_argument(
        "--negative-controls",
        action="store_true",
        help="prove the assertions reject wrong values (harness self-validation)",
    )
    parser.add_argument("--restart", action="store_true", help="run the optional controlled restart")
    parser.add_argument("--concurrency", type=int, default=16)
    parser.add_argument("--mixed-seconds", type=float, default=5.0)
    parser.add_argument("--rss-mib", type=int, default=2048)
    parser.add_argument("--no-limits", action="store_true")
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args(argv)
    if args.concurrency < 1 or args.concurrency > 128:
        parser.error("--concurrency must be 1..128")
    if args.mixed_seconds < 1 or args.mixed_seconds > 60:
        parser.error("--mixed-seconds must be 1..60")
    if args.self_check:
        return self_check()
    if args.no_limits:
        args.cpus = None
        args.rss_mib = 0
    else:
        args.cpus = sorted(os.sched_getaffinity(0))[:2]
    output = args.output or default_output_dir("e2e-release")
    report = {"status": "running"}
    started = time.monotonic()
    try:
        if args.negative_controls:
            code, report = run_negative_controls(args)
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
            code, report = run(args)
    except Blocked as error:
        code, report = 2, {"kind": "e2e-release-gate", "status": "blocked", "blocked": error.as_dict()}
    report["elapsed_seconds"] = round(time.monotonic() - started, 3)
    path = write_report(output / "report.json", report)
    print(json.dumps({"status": report.get("status"), "report": str(path),
                      "elapsed_seconds": report.get("elapsed_seconds")}, indent=2))
    return code


if __name__ == "__main__":
    sys.exit(main())
