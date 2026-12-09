#!/usr/bin/env python3
"""Bounded synthetic TCP/UDP fixture for the team1 Guard acceptance lab.

Runs inside the isolated lab network namespace. It never contacts a production
service and never reads a real secret: every payload is generated from a fixed
formula. It is deliberately small and stdlib-only so it can be reviewed and
unit-tested without opening a socket.

Modes:
  server  Bind TCP 21080, UDP 21090 and an out-of-scope UDP 21999 on one local
          address. Log the exact bytes received (with a scope label), echo them
          back, and exit after --max-seconds or SIGTERM.
  client  Send deterministic payloads for one --transport (tcp or udp), read the
          echoes, log send/echo digests, and exit non-zero if an in-scope
          exchange did not round-trip.

--scope selects what the client sends:
  in-scope      the preview matrix for the selected transport (UDP
                0/4/127/128/129/200, or TCP 127/128/129/200) plus one binary TCP
                payload in the TCP case. The zero-byte datagram uses a dedicated
                source port so its flow is distinct; it is sent only in the UDP
                case.
  out-of-scope  one datagram to the extra UDP port, echoed by the server, used
                to prove the TCX chain still runs in both directions while Guard
                emits no record for that tuple.

Every length is bounded. A zero-byte UDP datagram is a real test case and is
logged as `len=0` rather than treated as "nothing received".
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import select
import signal
import socket
import sys
import time
from pathlib import Path

# The preview bound in the reviewed Guard ABI. The client deliberately sends one
# byte below, exactly at, and one byte above it.
PREVIEW_BOUND = 128
UDP_LENGTHS = (0, 4, 127, 128, 129, 200)
TCP_LENGTHS = (127, 128, 129, 200)
BINARY_LENGTH = 200
OUT_OF_SCOPE_LENGTH = 16
OUT_OF_SCOPE_MARKER = b"OUT-OF-SCOPE!!!"


def payload(length: int, *, binary: bool = False, seed: int = 0) -> bytes:
    """Deterministic payload bytes; never derived from observed traffic.

    The length matrix is ASCII so the decoded preview can be compared exactly.
    The separate binary payload exercises arbitrary bytes at the transport
    layer and is verified from the server log, not from lossy preview text.
    """
    if binary:
        return bytes((index * 31 + 7 + seed) % 256 for index in range(length))
    return bytes((index % 26) + 65 + (seed % 26) for index in range(length))


def digest(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()


def log_line(path: Path, record: dict) -> None:
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, sort_keys=True) + "\n")
        handle.flush()
        os.fsync(handle.fileno())


def _install_stop_flag() -> dict[str, bool]:
    state = {"stop": False}

    def stop(_signum, _frame):
        state["stop"] = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    return state


def _udp_socket(bind: str, port: int) -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((bind, port))
    sock.setblocking(False)
    return sock


def run_server(args: argparse.Namespace) -> int:
    state = _install_stop_flag()
    log = Path(args.log)
    log.parent.mkdir(parents=True, exist_ok=True)
    log.write_text("", encoding="utf-8")

    tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tcp.bind((args.bind, args.tcp_port))
    tcp.listen(16)
    tcp.setblocking(False)

    udp = _udp_socket(args.bind, args.udp_port)
    extra = _udp_socket(args.bind, args.extra_udp_port)

    Path(args.ready).write_text(
        json.dumps(
            {
                "tcp_port": args.tcp_port,
                "udp_port": args.udp_port,
                "extra_udp_port": args.extra_udp_port,
            }
        ),
        encoding="utf-8",
    )

    deadline = time.monotonic() + args.max_seconds
    connections: dict[socket.socket, bytearray] = {}

    def log_udp(sock: socket.socket, scope: str) -> None:
        data, peer = sock.recvfrom(args.max_datagram)
        log_line(
            log,
            {
                "event": "recv",
                "transport": "udp",
                "scope": scope,
                "peer": f"{peer[0]}:{peer[1]}",
                "len": len(data),
                "sha256": digest(data),
                "hex": data.hex(),
            },
        )
        # Echo even a zero-byte datagram: the client must observe it.
        sock.sendto(data, peer)

    try:
        while not state["stop"] and time.monotonic() < deadline:
            readers = [tcp, udp, extra, *connections]
            ready, _, _ = select.select(readers, [], [], 0.25)
            for sock in ready:
                if sock is tcp:
                    client, peer = tcp.accept()
                    # Blocking with a bounded timeout: select already said the
                    # socket is readable, so recv returns immediately, and a
                    # blocking sendall cannot fail with BlockingIOError.
                    client.settimeout(2.0)
                    connections[client] = bytearray()
                    log_line(
                        log,
                        {
                            "event": "accept",
                            "transport": "tcp",
                            "scope": "in_scope",
                            "peer": f"{peer[0]}:{peer[1]}",
                        },
                    )
                    continue
                if sock is udp:
                    log_udp(udp, "in_scope")
                    continue
                if sock is extra:
                    log_udp(extra, "out_of_scope")
                    continue
                # A connected TCP client: the client half-closes after its one
                # payload, so accumulate until EOF and log/echo the whole payload
                # once. That keeps the server log independent of segment splits.
                buffer = connections[sock]
                try:
                    chunk = sock.recv(args.max_bytes)
                except (BlockingIOError, socket.timeout):
                    continue
                if chunk:
                    buffer.extend(chunk)
                    continue
                data = bytes(buffer)
                del connections[sock]
                if data:
                    log_line(
                        log,
                        {
                            "event": "recv",
                            "transport": "tcp",
                            "scope": "in_scope",
                            "len": len(data),
                            "sha256": digest(data),
                            "hex": data.hex(),
                        },
                    )
                    try:
                        sock.sendall(data)
                    except OSError:
                        pass
                sock.close()
    finally:
        for sock in connections:
            sock.close()
        tcp.close()
        udp.close()
        extra.close()
        log_line(log, {"event": "stopped", "transport": "server"})
    return 0


def _udp_exchange(
    udp: socket.socket, target: tuple[str, int], blob: bytes, args, *, src_port: int = 0
) -> dict:
    udp.sendto(blob, target)
    try:
        echo, _peer = udp.recvfrom(args.max_datagram)
    except socket.timeout:
        return {
            "event": "timeout",
            "transport": "udp",
            "scope": "in_scope",
            "len": len(blob),
            "src_port": src_port,
            "sha256": digest(blob),
            "ok": False,
        }
    return {
        "event": "exchange",
        "transport": "udp",
        "scope": "in_scope",
        "len": len(blob),
        "src_port": src_port,
        "sha256": digest(blob),
        "echo_len": len(echo),
        "echo_sha256": digest(echo),
        "ok": echo == blob,
    }


def _tcp_exchange(target: tuple[str, int], blob: bytes, args, deadline: float) -> dict:
    try:
        with socket.create_connection(target, timeout=min(2.0, args.max_seconds)) as tcp:
            tcp.sendall(blob)
            tcp.shutdown(socket.SHUT_WR)
            echo = b""
            while len(echo) < len(blob) and time.monotonic() < deadline:
                chunk = tcp.recv(args.max_bytes)
                if not chunk:
                    break
                echo += chunk
    except OSError as error:
        return {
            "event": "error",
            "transport": "tcp",
            "scope": "in_scope",
            "len": len(blob),
            "error": str(error),
            "ok": False,
        }
    return {
        "event": "exchange",
        "transport": "tcp",
        "scope": "in_scope",
        "len": len(blob),
        "sha256": digest(blob),
        "echo_len": len(echo),
        "echo_sha256": digest(echo),
        "ok": echo == blob,
    }


def run_client(args: argparse.Namespace) -> int:
    log = Path(args.log)
    log.parent.mkdir(parents=True, exist_ok=True)
    log.write_text("", encoding="utf-8")
    failures = 0
    deadline = time.monotonic() + args.max_seconds
    udp_target = (args.connect, args.udp_port)
    tcp_target = (args.connect, args.tcp_port)

    if args.scope == "out-of-scope":
        blob = OUT_OF_SCOPE_MARKER + payload(
            OUT_OF_SCOPE_LENGTH - len(OUT_OF_SCOPE_MARKER), binary=True, seed=1
        )
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.settimeout(min(2.0, args.max_seconds))
        udp.sendto(blob, (args.connect, args.out_of_scope_port))
        log_line(
            log,
            {
                "event": "sent",
                "transport": "udp",
                "scope": "out_of_scope",
                "port": args.out_of_scope_port,
                "len": len(blob),
                "sha256": digest(blob),
            },
        )
        try:
            echo, _peer = udp.recvfrom(args.max_datagram)
            ok = echo == blob
        except socket.timeout:
            ok = False
        udp.close()
        log_line(
            log,
            {
                "event": "exchange",
                "transport": "udp",
                "scope": "out_of_scope",
                "port": args.out_of_scope_port,
                "len": len(blob),
                "sha256": digest(blob),
                "ok": ok,
            },
        )
        failures += 0 if ok else 1
        log_line(log, {"event": "finished", "failures": failures})
        return 0 if failures == 0 else 1

    # Zero-byte datagram from a dedicated source port: a distinct flow whose
    # record must exist even though its body is empty. UDP case only.
    if args.transport == "udp":
        zero = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        zero.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        zero.bind((args.bind_client, args.zero_src_port))
        zero.settimeout(min(2.0, args.max_seconds))
        zero.sendto(b"", udp_target)
        try:
            echo, _peer = zero.recvfrom(1)
            ok = echo == b""
        except socket.timeout:
            ok = False
        zero.close()
        log_line(
            log,
            {
                "event": "exchange",
                "transport": "udp",
                "scope": "in_scope",
                "len": 0,
                "src_port": args.zero_src_port,
                "sha256": digest(b""),
                "echo_len": 0,
                "echo_sha256": digest(b""),
                "ok": ok,
            },
        )
        failures += 0 if ok else 1

        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.settimeout(min(2.0, args.max_seconds))
        for length in UDP_LENGTHS[1:]:
            record = _udp_exchange(udp, udp_target, payload(length), args)
            log_line(log, record)
            failures += 0 if record["ok"] else 1
        udp.close()

    if args.transport == "tcp":
        for length in TCP_LENGTHS:
            record = _tcp_exchange(tcp_target, payload(length), args, deadline)
            log_line(log, record)
            failures += 0 if record["ok"] else 1

        # Arbitrary binary bytes: verified from the server log, not from preview text.
        record = _tcp_exchange(
            tcp_target, payload(BINARY_LENGTH, binary=True), args, deadline
        )
        record["binary"] = True
        log_line(log, record)
        failures += 0 if record["ok"] else 1

    log_line(log, {"event": "finished", "failures": failures})
    return 0 if failures == 0 else 1


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)

    server = sub.add_parser("server")
    server.add_argument("--bind", required=True)
    server.add_argument("--tcp-port", type=int, required=True)
    server.add_argument("--udp-port", type=int, required=True)
    server.add_argument("--extra-udp-port", type=int, default=21999)
    server.add_argument("--log", required=True)
    server.add_argument("--ready", required=True)
    server.add_argument("--max-seconds", type=int, default=300)
    server.add_argument("--max-bytes", type=int, default=64 * 1024)
    server.add_argument("--max-datagram", type=int, default=64 * 1024)
    server.set_defaults(func=run_server)

    client = sub.add_parser("client")
    client.add_argument("--connect", required=True)
    client.add_argument("--bind-client", default="10.213.77.2")
    client.add_argument("--tcp-port", type=int, required=True)
    client.add_argument("--udp-port", type=int, required=True)
    client.add_argument("--log", required=True)
    client.add_argument("--scope", choices=("in-scope", "out-of-scope"), default="in-scope")
    client.add_argument("--transport", choices=("tcp", "udp"), required=True)
    client.add_argument("--max-seconds", type=int, default=60)
    client.add_argument("--max-bytes", type=int, default=64 * 1024)
    client.add_argument("--max-datagram", type=int, default=64 * 1024)
    client.add_argument("--out-of-scope-port", type=int, default=21999)
    client.add_argument("--zero-src-port", type=int, default=33417)
    client.set_defaults(func=run_client)

    args = parser.parse_args(argv)
    for name in ("max_seconds", "max_bytes", "max_datagram"):
        value = getattr(args, name)
        if not (1 <= value <= 3600 * 24):
            print(f"{name} out of bounds: {value}", file=sys.stderr)
            return 2
    for name in ("tcp_port", "udp_port"):
        value = getattr(args, name)
        if not (1 <= value <= 65535):
            print(f"{name} out of range", file=sys.stderr)
            return 2
    if args.mode == "server":
        if not (1 <= args.extra_udp_port <= 65535):
            print("extra-udp-port out of range", file=sys.stderr)
            return 2
        if args.extra_udp_port in (args.tcp_port, args.udp_port):
            print("extra-udp-port must differ from the in-scope ports", file=sys.stderr)
            return 2
    else:
        if not (1 <= args.out_of_scope_port <= 65535):
            print("out-of-scope port out of range", file=sys.stderr)
            return 2
        if not (1 <= args.zero_src_port <= 65535):
            print("zero-src-port out of range", file=sys.stderr)
            return 2
        if args.zero_src_port in (args.tcp_port, args.udp_port):
            print("zero-src-port must differ from the service ports", file=sys.stderr)
            return 2
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
