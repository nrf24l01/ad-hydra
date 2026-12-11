#!/usr/bin/env python3
"""Synthetic TCP + UDP echo fixture services for the guard-filtering lab.

Standalone loopback-safe echo servers, deliberately not the real CTF target
applications. Every received chunk is appended to a JSONL received-log
(`{"at_ms", "transport", "data_hex", "peer"}`) so a test can prove — from the
service side — that a matched payload never reached the service.

Usage:
  python3 fixture_service.py --log /path/received.jsonl --tcp-port 21080 --udp-port 21090
  python3 fixture_service.py --help

Bounded by design: one echo per connection, 64 KiB read cap, no state kept
beyond the log file the operator asked for.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import socket
import sys
import time
from pathlib import Path

READ_CAP = 64 * 1024


def append_log(path: Path, transport: str, data: bytes, peer: str) -> None:
    entry = {
        "at_ms": int(time.time() * 1000),
        "transport": transport,
        "data_hex": data.hex(),
        "peer": peer,
    }
    line = json.dumps(entry) + "\n"
    # The log is the lab's evidence file: append-only, line-buffered, and
    # never rewritten by the fixture itself.
    with path.open("a") as handle:
        handle.write(line)


async def tcp_echo(port: int, log_path: Path) -> None:
    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        peer_text = f"{peer[0]}:{peer[1]}" if peer else "?"
        try:
            data = await reader.read(READ_CAP)
            if data:
                append_log(log_path, "tcp", data, peer_text)
                writer.write(data)
                await writer.drain()
        except (ConnectionError, OSError):
            pass
        finally:
            writer.close()

    server = await asyncio.start_server(handle, "0.0.0.0", port)
    print(f"tcp echo on 0.0.0.0:{port}", flush=True)
    async with server:
        await server.serve_forever()


async def udp_echo(port: int, log_path: Path) -> None:
    class EchoProtocol(asyncio.DatagramProtocol):
        def connection_made(self, udp_transport: asyncio.DatagramTransport) -> None:
            self.transport = udp_transport

        def datagram_received(self, data: bytes, addr) -> None:
            append_log(log_path, "udp", data, f"{addr[0]}:{addr[1]}")
            self.transport.sendto(data, addr)

    loop = asyncio.get_running_loop()
    transport, _ = await loop.create_datagram_endpoint(
        EchoProtocol, local_addr=("0.0.0.0", port))
    print(f"udp echo on 0.0.0.0:{port}", flush=True)


async def main_async(args: argparse.Namespace) -> None:
    log_path = Path(args.log)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    if log_path.exists():
        # A fresh lab run must not read stale evidence from an earlier run.
        log_path.unlink()
    await asyncio.gather(
        tcp_echo(args.tcp_port, log_path),
        udp_echo(args.udp_port, log_path),
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--log", required=True, help="JSONL received-log path (reset at startup)")
    parser.add_argument("--tcp-port", type=int, required=True)
    parser.add_argument("--udp-port", type=int, required=True)
    args = parser.parse_args()
    try:
        asyncio.run(main_async(args))
    except KeyboardInterrupt:
        return 0
    except OSError as error:
        print(f"fixture failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    os.umask(0o077)
    sys.exit(main())
