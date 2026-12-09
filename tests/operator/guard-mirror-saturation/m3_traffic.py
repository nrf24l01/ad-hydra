#!/usr/bin/env python3
"""Bounded UDP echo fixture for the M3 selected-service traffic.

The client is pure and takes an injected ``exchange(payload) -> bytes``. The
server entrypoint (``serve``) is launched by the runtime inside the owned lab
namespace; it echoes a bounded number of datagrams and never forwards anywhere.
No socket is opened at import time or by the pure tests.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import sys
import time

import m3_contract as contract


def validate_address(host: str, port: int) -> tuple[str, int]:
    expected = contract.allowlisted_service("udp")
    if host != contract.LAB_SERVICE_ALLOWLIST["local_address"]:
        raise ValueError("host is not the owned lab address")
    if port != expected["port"]:
        raise ValueError("port is not the allowlisted UDP service port")
    return host, port


class UdpEchoFixture:
    def __init__(self, *, exchange, clock=time.monotonic):
        self._exchange = exchange
        self._clock = clock

    def run(self, plan: dict, *, payload: bytes) -> dict:
        if not isinstance(payload, bytes):
            raise ValueError("payload must be bytes")
        if len(payload) > plan["payload_bytes"]:
            raise ValueError("payload is longer than the fixed plan")
        if plan["may_be_raised_after_failure"] is not False:
            raise ValueError("the plan must be fixed before the test")
        start = self._clock()
        messages = 0
        application_bytes = 0
        sent = 0
        identical = True
        error = None
        for _ in range(plan["requests"]):
            elapsed = self._clock() - start
            if elapsed >= contract.BURST_MAX_SECONDS:
                break
            try:
                reply = self._exchange(payload)
            except OSError as exc:
                error = type(exc).__name__
                break
            sent += 1
            messages += 2  # request + response
            application_bytes += len(payload) * 2
            if reply != payload:
                identical = False
            if messages >= plan["messages"]:
                break
            if application_bytes >= plan["application_bytes"]:
                break
        seconds = self._clock() - start
        return {
            "requests_sent": sent,
            "messages": messages,
            "application_bytes": application_bytes,
            "seconds": seconds,
            "service_bytes_identical": identical and error is None and sent > 0,
            "raised_after_failure": False,
            "error": error,
            "payload_bytes": len(payload),
        }


def socket_transport(host: str, port: int, *, timeout: float):
    """A bounded datagram exchange to the owned address only."""
    validate_address(host, port)
    target = (host, port)

    def exchange(payload: bytes) -> bytes:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(payload, target)
            reply, _ = sock.recvfrom(65535)
            return reply

    return exchange


def server_argv(*, bind: str, port: int, max_seconds: float,
                max_messages: int, ready: str | None = None,
                python: str = sys.executable) -> list[str]:
    validate_address(bind, port)
    argv = [
        python, "-m", "m3_traffic", "serve",
        "--bind", f"{bind}:{port}",
        "--max-seconds", str(max_seconds),
        "--max-messages", str(max_messages),
    ]
    if ready is not None:
        argv += ["--ready", ready]
    return argv


def client_argv(*, target: str, port: int, requests: int, payload_bytes: int,
                interval_ms: int = 0, progress: str | None = None,
                result: str | None = None,
                python: str = sys.executable) -> list[str]:
    validate_address(target, port)
    if requests < 1 or not 0 <= payload_bytes <= 65507:
        raise ValueError("requests/payload are out of bounds")
    if not 0 <= interval_ms <= 1000:
        raise ValueError("interval_ms must be 0..=1000")
    argv = [
        python, "-m", "m3_traffic", "client",
        "--target", f"{target}:{port}",
        "--requests", str(requests),
        "--payload-bytes", str(payload_bytes),
        "--interval-ms", str(int(interval_ms)),
    ]
    if progress is not None:
        argv += ["--progress", progress]
    if result is not None:
        argv += ["--result", result]
    return argv


def serve(*, bind: str, port: int, max_seconds: float, max_messages: int,
          ready: str | None = None, clock=time.monotonic) -> int:
    """Bounded echo server. One datagram in, the same bytes out, then stop."""
    validate_address(bind, port)
    deadline = clock() + max_seconds
    served = 0
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((bind, port))
        sock.settimeout(0.2)
        if ready:
            descriptor = os.open(ready, os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                                 0o600)
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                handle.write("ready\n")
                handle.flush()
                os.fsync(handle.fileno())
        while served < max_messages and clock() < deadline:
            try:
                data, peer = sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            sock.sendto(data, peer)
            served += 1
    return 0


def client(*, target: str, port: int, requests: int,
           payload_bytes: int, interval_ms: int = 0,
           progress: str | None = None,
           result: str | None = None, sleep=time.sleep) -> dict:
    """Bounded, PACED UDP echo client. Returns the exact result dict.

    ``interval_ms`` sleeps between requests so a 200-request plan cannot finish
    before a supervisor's first 0.05 s progress poll — the in-flight proof needs
    the client to be provably alive when Core is stopped. ``progress`` is
    rewritten with the count of requests sent after each request; ``result``
    receives the final JSON result.
    """
    plan = contract.plan_burst(payload_bytes=payload_bytes, requests=requests)
    payload = b"m" * payload_bytes
    exchange = socket_transport(target, port, timeout=2.0)
    sent = [0]

    def counted(payload_bytes_in):
        if sent[0] and interval_ms:
            sleep(interval_ms / 1000.0)
        reply = exchange(payload_bytes_in)
        sent[0] += 1
        if progress:
            _atomic_write(progress, str(sent[0]))
        return reply

    fixture = UdpEchoFixture(exchange=counted)
    outcome = fixture.run(plan, payload=payload)
    if result:
        _atomic_write(result, json.dumps(outcome, sort_keys=True))
    return outcome


def _atomic_write(path: str, text: str) -> None:
    tmp = f"{path}.tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as handle:
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())
    os.replace(tmp, path)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    serve_parser = sub.add_parser("serve")
    serve_parser.add_argument("--bind", required=True)
    serve_parser.add_argument("--max-seconds", type=float, required=True)
    serve_parser.add_argument("--max-messages", type=int, required=True)
    serve_parser.add_argument("--ready", default=None)
    client_parser = sub.add_parser("client")
    client_parser.add_argument("--target", required=True)
    client_parser.add_argument("--requests", type=int, required=True)
    client_parser.add_argument("--payload-bytes", type=int, required=True)
    client_parser.add_argument("--interval-ms", type=int, default=0)
    client_parser.add_argument("--progress", default=None)
    client_parser.add_argument("--result", default=None)
    args = parser.parse_args(argv)
    if args.mode == "serve":
        host, _, port = args.bind.partition(":")
        return serve(bind=host, port=int(port), max_seconds=args.max_seconds,
                     max_messages=args.max_messages, ready=args.ready)
    if args.mode == "client":
        host, _, port = args.target.partition(":")
        result = client(target=host, port=int(port), requests=args.requests,
                        payload_bytes=args.payload_bytes,
                        interval_ms=args.interval_ms,
                        progress=args.progress, result=args.result)
        print(json.dumps(result, sort_keys=True))
        return 0
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
