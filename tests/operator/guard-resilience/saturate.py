#!/usr/bin/env python3
"""Bounded UDP saturation sink/sender for the Guard resilience harness.

This is the only traffic generator the harness uses. It is deliberately small,
stdlib-only and hard-capped: every mode requires a finite ``--max-packets``,
``--payload``, ``--max-rate``, ``--max-seconds`` and ``--max-bytes``. There is
no "unlimited" mode and no arbitrary-host input: the caller passes one approved
lab address and one approved port.

The sink binds a large ``SO_RCVBUF``, counts datagrams/bytes and keeps an
order-independent aggregate SHA-256 of the payloads. It never writes per packet
and never fsyncs per packet: it writes one JSON summary at the end. The sender
uses the same aggregate so the harness can prove the original service received
the exact bytes the client sent (no Guard-side corruption).

The aggregate is ``sha256(b"".join(sorted(per_packet_sha256)))``; it is order
independent (UDP delivery order is not a contract) and payload sensitive.

Modes:
  send   deterministic bounded sender
  sink   bounded receive-only sink
  caps   validate a cap set against the case's hard caps and print it

Run inside the lab network namespace only. Never run locally.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import select
import signal
import socket
import sys
import time
from pathlib import Path

# Hard caps are the product of the bounded plan. A caller may lower them but
# never raise them, and a missing/zero value is refused (no unbounded flood).
HARD_CAPS: dict[str, dict[str, int]] = {
    "spool_cap": {
        "max_packets": 30000,
        "payload": 512,
        "max_rate": 750,
        "max_seconds": 60,
        "max_bytes": 20 * 1024 * 1024,
    },
    "kernel_ring": {
        "max_packets": 8000,
        "payload": 64,
        "max_rate": 5000,
        "max_seconds": 3,
        "max_bytes": 1 * 1024 * 1024,
    },
    "resource": {
        "max_packets": 60000,
        "payload": 128,
        "max_rate": 200,
        "max_seconds": 60,
        "max_bytes": 8 * 1024 * 1024,
    },
}

CAP_FIELDS = ("max_packets", "payload", "max_rate", "max_seconds", "max_bytes")

# The only addresses this generator may ever contact. There is no arbitrary-host
# mode: a caller cannot point it at a production or third-party address.
LAB_SUBNET_PREFIX = "10.213.77."
LAB_ALLOWED_ADDRESSES = frozenset({"10.213.77.1", "10.213.77.2"})


class TargetError(ValueError):
    """A target is outside the owned lab subnet."""


def check_target(address: str) -> str:
    """Refuse any address outside the approved lab subnet/allowlist."""
    if address not in LAB_ALLOWED_ADDRESSES:
        raise TargetError(
            f"target {address!r} is outside the owned lab allowlist "
            f"({sorted(LAB_ALLOWED_ADDRESSES)})"
        )
    return address

_SIZE_RE = re.compile(r"^([0-9]+)\s*([a-zA-Z]*)$")
_SIZE_UNITS = {
    "": 1,
    "b": 1,
    "k": 1024,
    "kb": 1024,
    "kib": 1024,
    "m": 1024 * 1024,
    "mb": 1024 * 1024,
    "mib": 1024 * 1024,
    "g": 1024 * 1024 * 1024,
    "gb": 1024 * 1024 * 1024,
    "gib": 1024 * 1024 * 1024,
}


class CapError(ValueError):
    """A cap is missing, non-finite or above the case's hard cap."""


def parse_size(text: str) -> int:
    """Parse ``8388608``, ``20MiB``, ``1M`` ...; refuse anything else."""
    match = _SIZE_RE.fullmatch(str(text).strip())
    if not match:
        raise CapError(f"not a bounded size: {text!r}")
    number, unit = match.groups()
    factor = _SIZE_UNITS.get(unit.lower())
    if factor is None:
        raise CapError(f"unknown size unit: {unit!r}")
    value = int(number) * factor
    if value <= 0:
        raise CapError(f"size must be positive: {text!r}")
    return value


def validate_caps(actual: dict, hard: dict) -> tuple[bool, list[str]]:
    """Validate a cap set against a hard cap set.

    * every hard field must be present;
    * every value must be an ``int`` (a ``bool`` is refused) and positive;
    * no value may exceed the hard cap;
    * no unknown field is accepted (a hidden knob is refused).
    """
    problems: list[str] = []
    for field in CAP_FIELDS:
        if field not in actual:
            problems.append(f"missing {field}")
            continue
        value = actual[field]
        if isinstance(value, bool) or not isinstance(value, int):
            problems.append(f"{field} is not an integer: {value!r}")
            continue
        if value <= 0:
            problems.append(f"{field} must be positive: {value}")
            continue
        if value > hard[field]:
            problems.append(f"{field}={value} exceeds hard cap {hard[field]}")
    for field in actual:
        if field not in hard:
            problems.append(f"unknown cap field: {field}")
    return (not problems, problems)


def build_send_argv(
    python: str, script: str, connect: str, port: int, caps: dict, out: str
) -> list[str]:
    """The exact bounded sender argv; used by the driver and the pure test."""
    return [
        python,
        script,
        "send",
        "--connect",
        str(connect),
        "--port",
        str(port),
        "--max-packets",
        str(caps["max_packets"]),
        "--payload",
        str(caps["payload"]),
        "--max-rate",
        str(caps["max_rate"]),
        "--max-seconds",
        str(caps["max_seconds"]),
        "--max-bytes",
        str(caps["max_bytes"]),
        "--out",
        out,
    ]


def _aggregate_from_digests(digests: list[bytes]) -> str:
    hasher = hashlib.sha256()
    for digest in sorted(digests):
        hasher.update(digest)
    return hasher.hexdigest()


def aggregate_digest(payloads: list[bytes]) -> str:
    """Order-independent aggregate SHA-256 over the payloads."""
    return _aggregate_from_digests([hashlib.sha256(p).digest() for p in payloads])


def payload_for(index: int, length: int) -> bytes:
    """Deterministic payload bytes; never derived from observed traffic."""
    if length < 0:
        raise CapError("payload must be non-negative")
    if length == 0:
        return b""
    block = hashlib.sha256(index.to_bytes(8, "big", signed=False)).digest()
    repeats = (length // len(block)) + 1
    return (block * repeats)[:length]


def _write_json(path: str | None, data: dict) -> None:
    if not path:
        return
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def _caps_from_args(args: argparse.Namespace) -> dict:
    return {
        "max_packets": args.max_packets,
        "payload": args.payload,
        "max_rate": args.max_rate,
        "max_seconds": args.max_seconds,
        "max_bytes": args.max_bytes,
    }


def run_send(args: argparse.Namespace) -> int:
    check_target(args.connect)
    caps = _caps_from_args(args)
    ok, problems = validate_caps(caps, HARD_CAPS[args.case])
    if not ok:
        print("saturate: " + "; ".join(problems), file=sys.stderr)
        return 2
    target = (args.connect, args.port)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1 << 20)
    interval = 1.0 / caps["max_rate"]
    start = time.monotonic()
    next_at = start
    sent = 0
    total = 0
    digests: list[bytes] = []
    try:
        while (
            sent < caps["max_packets"]
            and total < caps["max_bytes"]
            and (time.monotonic() - start) < caps["max_seconds"]
        ):
            payload = payload_for(sent, caps["payload"])
            try:
                sock.sendto(payload, target)
            except OSError as error:
                print(f"saturate: send failed: {error}", file=sys.stderr)
                return 1
            digests.append(hashlib.sha256(payload).digest())
            sent += 1
            total += len(payload)
            next_at += interval
            delay = next_at - time.monotonic()
            if delay > 0:
                time.sleep(delay)
    finally:
        sock.close()
    elapsed = max(time.monotonic() - start, 1e-9)
    summary = {
        "event": "send",
        "case": args.case,
        "connect": args.connect,
        "port": args.port,
        "packets": sent,
        "payload": caps["payload"],
        "bytes": total,
        "elapsed_s": elapsed,
        "rate_pps": sent / elapsed,
        "digest": _aggregate_from_digests(digests),
        "caps": caps,
    }
    _write_json(args.out, summary)
    print(json.dumps(summary, sort_keys=True))
    return 0


def run_sink(args: argparse.Namespace) -> int:
    check_target(args.bind)
    if args.max_seconds <= 0 or args.max_bytes <= 0:
        print("saturate: sink bounds must be positive", file=sys.stderr)
        return 2
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, args.rcvbuf)
    sock.bind((args.bind, args.port))
    sock.setblocking(False)
    stop = {"stop": False}

    def _stop(_signum, _frame):
        stop["stop"] = True

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    start = time.monotonic()
    packets = 0
    total = 0
    digests: list[bytes] = []
    try:
        while (
            not stop["stop"]
            and total < args.max_bytes
            and (time.monotonic() - start) < args.max_seconds
        ):
            if args.stop_file and os.path.exists(args.stop_file):
                break
            ready, _, _ = select.select([sock], [], [], 0.2)
            if not ready:
                continue
            try:
                data, _peer = sock.recvfrom(65535)
            except (BlockingIOError, InterruptedError):
                continue
            except OSError as error:
                print(f"saturate: sink recv failed: {error}", file=sys.stderr)
                break
            packets += 1
            total += len(data)
            digests.append(hashlib.sha256(data).digest())
    finally:
        actual_rcvbuf = sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
        sock.close()
    summary = {
        "event": "sink",
        "bind": args.bind,
        "port": args.port,
        "packets": packets,
        "bytes": total,
        "elapsed_s": max(time.monotonic() - start, 1e-9),
        "digest": _aggregate_from_digests(digests),
        "rcvbuf": actual_rcvbuf,
        "max_bytes": args.max_bytes,
        "max_seconds": args.max_seconds,
    }
    _write_json(args.out, summary)
    print(json.dumps(summary, sort_keys=True))
    return 0


def run_caps(args: argparse.Namespace) -> int:
    caps = {
        "max_packets": args.max_packets,
        "payload": args.payload,
        "max_rate": args.max_rate,
        "max_seconds": args.max_seconds,
        "max_bytes": args.max_bytes,
    }
    ok, problems = validate_caps(caps, HARD_CAPS[args.case])
    payload = {"ok": ok, "case": args.case, "caps": caps, "problems": problems}
    if args.format == "tsv":
        print("\t".join(f"{k}={caps[k]}" for k in CAP_FIELDS))
    else:
        print(json.dumps(payload, sort_keys=True))
    return 0 if ok else 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)

    def add_caps(p: argparse.ArgumentParser) -> None:
        p.add_argument("--case", choices=tuple(HARD_CAPS), required=True)
        p.add_argument("--max-packets", type=int, required=True)
        p.add_argument("--payload", type=int, required=True)
        p.add_argument("--max-rate", type=int, required=True)
        p.add_argument("--max-seconds", type=int, required=True)
        p.add_argument("--max-bytes", type=parse_size, required=True)

    send = sub.add_parser("send")
    add_caps(send)
    send.add_argument("--connect", required=True)
    send.add_argument("--port", type=int, required=True)
    send.add_argument("--out")
    send.set_defaults(func=run_send)

    sink = sub.add_parser("sink")
    sink.add_argument("--bind", required=True)
    sink.add_argument("--port", type=int, required=True)
    sink.add_argument("--max-seconds", type=int, required=True)
    sink.add_argument("--max-bytes", type=parse_size, required=True)
    sink.add_argument("--rcvbuf", type=int, default=8 * 1024 * 1024)
    sink.add_argument("--stop-file")
    sink.add_argument("--out")
    sink.set_defaults(func=run_sink)

    caps = sub.add_parser("caps")
    add_caps(caps)
    caps.add_argument("--format", choices=("json", "tsv"), default="json")
    caps.set_defaults(func=run_caps)

    return parser


def main(argv: list[str]) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except (CapError, TargetError) as error:
        print(f"saturate: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
