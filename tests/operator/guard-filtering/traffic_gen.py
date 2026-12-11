#!/usr/bin/env python3
"""Configurable traffic generator for the guard-filtering lab.

Sends echo requests at a fixed rate over TCP and/or UDP and reports RTT
percentiles plus send/error counts as JSON on stdout. Payload patterns:

  text    ASCII filler (no lab marker) — baseline load
  marker  one unique GFMARK marker — used by drop scenarios
  binary  NUL/0xFF-heavy payload — hex-exact round-trip checks
  split   a marker deliberately split across two TCP segments — packet-scope
          limitation demonstration (sent with a delayed second write)

Every number printed is a measurement of this run; the generator asserts
nothing itself.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import socket
import statistics
import sys
import time

FILLER = "Lorem ipsum dolor sit amet, consectetur adipiscing elit. " * 2


def build_payload(pattern: str, marker: str, size: int) -> bytes:
    if pattern == "text":
        body = FILLER.encode()
    elif pattern == "marker":
        body = f"GET /{marker}/ HTTP/1.0\r\n\r\n".encode()
    elif pattern == "binary":
        body = bytes((index * 7 + (0x00 if index % 3 == 0 else 0xFF)) % 256 for index in range(size))
        # Guarantee NUL and 0xFF are present regardless of size arithmetic.
        body = b"\x00\xff" + body[:-2]
    elif pattern == "split":
        body = marker.encode()
    else:
        raise ValueError(f"unknown pattern {pattern}")
    return body[:size] if len(body) > size else body


READ_CAP = 65536


async def tcp_worker(host: str, port: int, pattern: str, marker: str, size: int,
                     rate_hz: float, duration_s: float, results: dict) -> None:
    interval = 1.0 / rate_hz if rate_hz > 0 else 0.0
    deadline = time.monotonic() + duration_s
    rtts: list[float] = []
    sent = errors = 0
    while time.monotonic() < deadline:
        started = time.monotonic()
        payload = build_payload(pattern, marker, size)
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port), timeout=5.0)
            if pattern == "split":
                # Two writes several segments apart; TCP may or may not coalesce
                # them — that ambiguity is exactly what the test measures.
                half = len(payload) // 2
                writer.write(payload[:half])
                await writer.drain()
                await asyncio.sleep(0.02)
                writer.write(payload[half:])
            else:
                writer.write(payload)
            await writer.drain()
            echo = await asyncio.wait_for(reader.read(READ_CAP), timeout=5.0)
            rtts.append((time.monotonic() - started) * 1000.0)
            sent += 1
            results.setdefault("echo_matches", 0)
            if pattern != "split" and echo == payload:
                results["echo_matches"] += 1
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionError, OSError):
                pass
        except (OSError, asyncio.TimeoutError):
            errors += 1
        if interval:
            sleep_left = interval - (time.monotonic() - started)
            if sleep_left > 0:
                await asyncio.sleep(sleep_left)
    results["tcp"] = {
        "sent": sent, "errors": errors,
        "rtt_ms_p50": statistics.median(rtts) if rtts else None,
        "rtt_ms_p99": (sorted(rtts)[max(0, int(len(rtts) * 0.99) - 1)] if rtts else None),
        "samples": len(rtts),
    }


def udp_worker(host: str, port: int, pattern: str, marker: str, size: int,
               rate_hz: float, duration_s: float, results: dict) -> None:
    interval = 1.0 / rate_hz if rate_hz > 0 else 0.0
    deadline = time.monotonic() + duration_s
    sent = answered = 0
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.settimeout(1.0)
        while time.monotonic() < deadline:
            payload = build_payload(pattern, marker, size)
            started = time.monotonic()
            client.sendto(payload, (host, port))
            sent += 1
            try:
                data, _ = client.recvfrom(65536)
                if data == payload:
                    answered += 1
                    results.setdefault("udp_rtt_ms", []).append((time.monotonic() - started) * 1000.0)
            except socket.timeout:
                pass
            if interval:
                sleep_left = interval - (time.monotonic() - started)
                if sleep_left > 0:
                    time.sleep(sleep_left)
    rtts = results.pop("udp_rtt_ms", [])
    results["udp"] = {
        "sent": sent, "answered": answered,
        "rtt_ms_p50": statistics.median(rtts) if rtts else None,
        "rtt_ms_p99": (sorted(rtts)[max(0, int(len(rtts) * 0.99) - 1)] if rtts else None),
        "samples": len(rtts),
    }


async def run(args: argparse.Namespace) -> dict:
    marker = args.marker or "GFMARK-NOOP"
    results: dict = {"started_at_ms": int(time.time() * 1000), "pattern": args.pattern}
    tasks = []
    if args.tcp_port:
        tasks.append(tcp_worker(args.host, args.tcp_port, args.pattern, marker,
                                args.size, args.rate, args.duration, results))
    loop = asyncio.get_running_loop()
    if args.udp_port:
        await loop.run_in_executor(None, lambda: udp_worker(
            args.host, args.udp_port, args.pattern, marker,
            args.size, args.rate, args.duration, results))
    if tasks:
        await asyncio.gather(*tasks)
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--tcp-port", type=int)
    parser.add_argument("--udp-port", type=int)
    parser.add_argument("--pattern", choices=["text", "marker", "binary", "split"], default="text")
    parser.add_argument("--marker", default=None, help="marker string for marker/split patterns")
    parser.add_argument("--size", type=int, default=256, help="payload size in bytes")
    parser.add_argument("--rate", type=float, default=50.0, help="requests per second per transport")
    parser.add_argument("--duration", type=float, default=5.0, help="seconds of traffic")
    args = parser.parse_args()
    if not args.tcp_port and not args.udp_port:
        print("choose --tcp-port and/or --udp-port", file=sys.stderr)
        return 2
    results = asyncio.run(run(args))
    json.dump(results, sys.stdout, indent=2)
    print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
