#!/usr/bin/env python3
"""Read-only verification helpers for the team1 Guard acceptance driver.

Three independent modes, each printing one JSON object and exiting non-zero on a
failed gate:

  db       Inspect the Core SQLite database directly (read-only). Proves that
           Core persisted rows for the Guard epoch and advanced the durable ACK
           watermark only through the committed cursor. It never decodes the
           compressed payloads; that is the API mode's job.

  api      Log in to the loopback Core API and read the decoded traffic. Proves
           exact datagram lengths, directions, ports, capture identity and
           coverage truthfulness, and that Guard never captured the
           out-of-scope tuple. The password is read from stdin, never argv or
           the environment.

  fixture  Compare the fixture server and client JSONL logs. Proves the service
           received the exact bytes the client sent (TCX observation did not
           alter them), that the zero-byte datagram arrived, and that the
           out-of-scope exchange really happened.

The helper is intentionally stdlib-only. It opens no socket in `db`/`fixture`
mode and only a loopback HTTP connection in `api` mode.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sqlite3
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

PREVIEW_BOUND = 128
UDP_LENGTHS = (0, 4, 127, 128, 129, 200)
TCP_LENGTHS = (127, 128, 129, 200)


def _fail(message: str) -> None:
    print(message, file=sys.stderr)


def _digest(blob: bytes) -> str:
    return hashlib.sha256(blob).hexdigest()


def flow_id_of(flow: dict) -> str | None:
    """Flow rows are keyed `flow_id`; `id` is only a defensive fallback."""
    value = flow.get("flow_id") or flow.get("id")
    return value if isinstance(value, str) and value else None


def _result(gates: dict[str, bool], detail: dict) -> int:
    ok = all(gates.values())
    print(json.dumps({"ok": ok, "gates": gates, "detail": detail}, sort_keys=True))
    return 0 if ok else 1


# ---------------------------------------------------------------------------
# db
# ---------------------------------------------------------------------------


def run_db(args: argparse.Namespace) -> int:
    path = Path(args.db)
    if not path.is_file():
        _fail(f"database not found: {path}")
        return 1
    connection = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    connection.row_factory = sqlite3.Row
    try:
        sources = [
            dict(row)
            for row in connection.execute(
                "SELECT epoch, backend_kind, instance_id, first_seen_ms, last_seen_ms "
                "FROM capture_source WHERE backend_kind='guard' ORDER BY last_seen_ms DESC"
            )
        ]
        gate_sources = len(sources) >= 1 and all(
            source["instance_id"] for source in sources
        )
        epoch = sources[0]["epoch"] if sources else None

        ack = None
        if epoch is not None:
            row = connection.execute(
                "SELECT last_committed_sequence FROM capture_ack WHERE spool_epoch_id=?",
                (epoch,),
            ).fetchone()
            ack = row[0] if row else None
        gate_ack = ack is not None and ack > 0

        losses = []
        flows: dict[str, int] = {}
        messages: dict[str, int] = {}
        events: dict[str, int] = {}
        for service in args.service:
            losses.extend(
                dict(row)
                for row in connection.execute(
                    "SELECT service_id, reason, count FROM capture_loss WHERE service_id=?",
                    (service,),
                )
            )
            flows[service] = connection.execute(
                "SELECT COUNT(*) FROM traffic_flows_zstd WHERE service_id=?",
                (service,),
            ).fetchone()[0]
            messages[service] = connection.execute(
                "SELECT COUNT(*) FROM traffic_messages_zstd WHERE service_id=?",
                (service,),
            ).fetchone()[0]
            events[service] = connection.execute(
                "SELECT COUNT(*) FROM traffic_events_zstd WHERE service_id=?",
                (service,),
            ).fetchone()[0]
        gate_loss = len(losses) == 0
        gate_rows = all(flows[s] >= 1 and messages[s] >= 1 for s in args.service)

        return _result(
            {
                "guard_capture_source_present": gate_sources,
                "capture_ack_watermark_advanced": gate_ack,
                "no_capture_loss": gate_loss,
                "core_persisted_rows": gate_rows,
            },
            {
                "sources": sources,
                "ack": ack,
                "losses": losses,
                "flows": flows,
                "messages": messages,
                "events": events,
            },
        )
    finally:
        connection.close()


# ---------------------------------------------------------------------------
# api
# ---------------------------------------------------------------------------


class ApiError(RuntimeError):
    pass


def _request(url: str, *, method: str = "GET", token: str | None = None) -> dict:
    headers = {"Accept": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        raise ApiError(f"{method} {url} -> HTTP {error.code}") from error
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as error:
        raise ApiError(f"{method} {url} -> {error}") from error


def _login(base: str, origin: str, username: str, password: str) -> str:
    data = json.dumps({"username": username, "password": password}).encode("utf-8")
    request = urllib.request.Request(
        f"{base}/api/v1/auth/login",
        data=data,
        headers={
            "Accept": "application/json",
            "Content-Type": "application/json",
            "Origin": origin,
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as error:
        raise ApiError(f"login -> HTTP {error.code}") from error
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as error:
        raise ApiError(f"login -> {error}") from error
    token = payload.get("access_token")
    if not token:
        raise ApiError("login returned no access_token")
    return token


def _attach(message: dict, flow: dict) -> dict:
    attached = dict(message)
    attached["_transport"] = flow.get("transport")
    attached["_upstream_port"] = (flow.get("upstream") or {}).get("port")
    attached["_client_ip"] = (flow.get("client") or {}).get("ip")
    attached["_client_port"] = (flow.get("client") or {}).get("port")
    # The envelope owns service_id; preserve it so the gate can prove the
    # decoded capture belongs to the configured case service.
    attached["_service_id"] = flow.get("service_id")
    return attached


def evaluate_api(flows: list[dict], messages: list[dict], ctx: dict) -> tuple[dict, dict]:
    """Pure gate evaluation over already-fetched rows.

    Every gate requires real rows: an empty dataset fails, and a length gate
    matches `body_bytes_seen` exactly so a 200-byte row can never satisfy the
    129-byte gate.

    The documented first Guard slice attaches exactly one service/one transport.
    TCP and UDP are therefore evaluated as separate cases: the TCP case requires
    the TCP gates, the UDP case the UDP gates, and both cases require
    `service_scope` + `expected_services_present` over the case service.
    """
    epoch = ctx["epoch"]
    udp_port = ctx["udp_port"]
    tcp_port = ctx["tcp_port"]
    out_port = ctx["out_of_scope_port"]
    client_ip = ctx["client_ip"]
    zero_src = ctx["zero_src_port"]
    marker = ctx.get("marker", "")
    transport = ctx.get("transport")
    expected_services = list(ctx.get("services") or [])

    gates: dict[str, bool] = {}
    gates["transport_known"] = transport in ("tcp", "udp")
    expected_transport_id = {"tcp": 1, "udp": 2}.get(transport)
    gates["records_present"] = len(flows) > 0 and len(messages) > 0
    gates["transport_scope"] = (
        expected_transport_id is not None
        and bool(flows)
        and bool(messages)
        and all(flow.get("transport") == expected_transport_id for flow in flows)
        and all(
            message.get("_transport") == expected_transport_id for message in messages
        )
    )

    gates["guard_capture_identity"] = bool(messages) and all(
        message.get("spool_epoch_id") == epoch
        and isinstance(message.get("capture_sequence"), int)
        and message.get("capture_sequence") > 0
        for message in messages
    )

    # Service scoping is a positive proof, not a CLI decoration: every returned
    # flow and every attached message must belong to an expected service. A
    # foreign row fails even when its ports/lengths are otherwise valid.
    def message_service(message: dict) -> object:
        own = message.get("service_id")
        attached = message.get("_service_id")
        if own is not None and attached is not None and own != attached:
            return "__conflict__"
        return attached if attached is not None else own

    gates["service_scope"] = (
        bool(expected_services)
        and bool(flows)
        and bool(messages)
        and all(flow.get("service_id") in expected_services for flow in flows)
        and all(message_service(message) in expected_services for message in messages)
    )

    gates["expected_services_present"] = bool(expected_services) and all(
        any(flow.get("service_id") == service for flow in flows)
        and any(message_service(message) == service for message in messages)
        for service in expected_services
    )

    gates["fixture_identity"] = bool(messages) and all(
        message.get("_client_ip") == client_ip
        and message.get("protocol_id") == "raw"
        and message.get("_upstream_port") in (udp_port, tcp_port)
        for message in messages
    )

    def rows(transport_id: int, length: int, direction: int) -> list[dict]:
        return [
            message
            for message in messages
            if message.get("_transport") == transport_id
            and message.get("body_bytes_seen") == length
            and message.get("direction") == direction
        ]

    def udp_gate(length: int) -> bool:
        expected_coverage = "partial" if length > PREVIEW_BOUND else "complete_for_scope"
        for direction in (1, 2):
            matched = rows(2, length, direction)
            if not any(
                len(str(message.get("preview", ""))) == min(length, PREVIEW_BOUND)
                and bool(message.get("preview_truncated")) == (length > PREVIEW_BOUND)
                and message.get("coverage_state") == expected_coverage
                for message in matched
            ):
                return False
        return True

    if transport == "udp":
        for length in UDP_LENGTHS:
            gates[f"udp_len_{length}"] = udp_gate(length)

        udp_messages = [m for m in messages if m.get("_transport") == 2]
        gates["udp_preview_bound"] = bool(udp_messages) and all(
            len(str(message.get("preview", "")))
            == min(int(message.get("body_bytes_seen") or 0), PREVIEW_BOUND)
            for message in udp_messages
        )

        zero_flows = [
            flow
            for flow in flows
            if flow.get("transport") == 2
            and (flow.get("client") or {}).get("port") == zero_src
            and (flow.get("upstream") or {}).get("port") == udp_port
        ]
        gates["udp_zero_flow_distinct"] = len(zero_flows) == 1

    if transport == "tcp":

        def tcp_direction(direction: int) -> bool:
            matched = [
                message
                for message in messages
                if message.get("_transport") == 1
                and message.get("direction") == direction
                and int(message.get("body_bytes_seen") or 0) > 0
            ]
            return any(
                len(str(message.get("preview", "")))
                == min(int(message["body_bytes_seen"]), PREVIEW_BOUND)
                and bool(message.get("preview_truncated"))
                == (int(message["body_bytes_seen"]) > PREVIEW_BOUND)
                for message in matched
            )

        tcp_messages = [m for m in messages if m.get("_transport") == 1]
        gates["tcp_binary_direction"] = tcp_direction(1) and tcp_direction(2)
        gates["no_full_stream_claim"] = bool(tcp_messages) and all(
            message.get("entire_parse") is not True for message in tcp_messages
        )

    gates["no_out_of_scope_capture"] = bool(flows) and bool(messages) and not any(
        message.get("_upstream_port") == out_port
        or (marker and marker in str(message.get("preview", "")))
        for message in messages
    ) and not any(
        (flow.get("upstream") or {}).get("port") == out_port for flow in flows
    )

    detail = {
        "flows": len(flows),
        "messages": len(messages),
        "services": expected_services,
        "transport": transport,
        "udp_direction1": {
            str(length): len(rows(2, length, 1)) for length in UDP_LENGTHS
        },
        "zero_flows": len(
            [
                flow
                for flow in flows
                if flow.get("transport") == 2
                and (flow.get("client") or {}).get("port") == zero_src
                and (flow.get("upstream") or {}).get("port") == udp_port
            ]
        ),
    }
    return gates, detail



def run_api(args: argparse.Namespace) -> int:
    password = sys.stdin.readline().rstrip("\n")
    if not password:
        _fail("api mode requires the password on stdin")
        return 1
    try:
        token = _login(args.base, args.origin, args.user, password)
        page = _request(f"{args.base}/api/v1/traffic/flows?limit=100", token=token)
        flows = page.get("items", [])
        messages: list[dict] = []
        for flow in flows:
            flow_id = flow_id_of(flow)
            if not flow_id:
                continue
            page = _request(
                f"{args.base}/api/v1/traffic/flows/{urllib.parse.quote(flow_id)}/messages?limit=100",
                token=token,
            )
            for message in page.get("items", []):
                messages.append(_attach(message, flow))
    except ApiError as error:
        _fail(str(error))
        return 1

    ctx = {
        "epoch": args.epoch,
        "udp_port": args.udp_port,
        "tcp_port": args.tcp_port,
        "out_of_scope_port": args.out_of_scope_port,
        "client_ip": args.client_ip,
        "zero_src_port": args.zero_src_port,
        "marker": args.marker,
        "services": list(args.service),
        "transport": args.transport,
    }
    gates, detail = evaluate_api(flows, messages, ctx)
    return _result(gates, detail)


# ---------------------------------------------------------------------------
# fixture
# ---------------------------------------------------------------------------


def _read_jsonl(path: Path) -> list[dict]:
    records = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            records.append(json.loads(line))
    return records


def evaluate_fixture(
    server: list[dict],
    client: list[dict],
    out_client: list[dict],
    *,
    transport: str = "udp",
) -> tuple[dict, dict]:
    """Pure fixture-log gates for one case transport.

    `udp_zero_byte_received` is a UDP-only requirement: a TCP case never sends
    a zero-byte datagram and must not be failed for its absence. Every other
    gate (round trip, exact bytes, out-of-scope exercised/absent) applies to
    both cases.
    """
    in_scope_sent = [
        row for row in client if row.get("event") == "exchange" and row.get("scope") == "in_scope"
    ]
    in_scope_recv = [
        row for row in server if row.get("event") == "recv" and row.get("scope") == "in_scope"
    ]
    out_recv = [
        row
        for row in server
        if row.get("event") == "recv" and row.get("scope") == "out_of_scope"
    ]
    out_sent = [row for row in out_client if row.get("event") == "sent"]
    out_exchange = [
        row
        for row in out_client
        if row.get("event") == "exchange" and row.get("scope") == "out_of_scope"
    ]

    gates: dict[str, bool] = {}
    gates["logs_present"] = True
    gates["client_round_trip"] = len(in_scope_sent) > 0 and all(
        row.get("ok") for row in in_scope_sent
    )
    recv_pairs = {(row.get("transport"), row.get("sha256")) for row in in_scope_recv}
    gates["service_received_original_bytes"] = len(in_scope_sent) > 0 and all(
        (row.get("transport"), row.get("sha256")) in recv_pairs for row in in_scope_sent
    )
    if transport == "udp":
        gates["udp_zero_byte_received"] = any(
            row.get("transport") == "udp" and row.get("len") == 0 for row in in_scope_recv
        )

    out_sha = {row.get("sha256") for row in out_sent}
    gates["out_of_scope_exercised"] = (
        len(out_sent) >= 1
        and len(out_exchange) >= 1
        and all(row.get("ok") for row in out_exchange)
        and len(out_recv) >= 1
        and all(row.get("sha256") in out_sha for row in out_recv)
    )
    gates["out_of_scope_not_in_scope"] = not any(
        row.get("sha256") in out_sha for row in in_scope_recv
    )

    detail = {
        "transport": transport,
        "in_scope_exchanges": len(in_scope_sent),
        "in_scope_received": len(in_scope_recv),
        "out_of_scope_sent": len(out_sent),
        "out_of_scope_received": len(out_recv),
    }
    return gates, detail


def run_fixture(args: argparse.Namespace) -> int:
    try:
        server = _read_jsonl(Path(args.server_log))
        client = _read_jsonl(Path(args.client_log))
        out_client = _read_jsonl(Path(args.out_of_scope_log))
    except OSError as error:
        _fail(f"cannot read fixture logs: {error}")
        return _result({"logs_present": False}, {"error": str(error)})

    gates, detail = evaluate_fixture(
        server,
        client,
        out_client,
        transport=getattr(args, "transport", "udp"),
    )
    return _result(gates, detail)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)

    db = sub.add_parser("db")
    db.add_argument("--db", required=True)
    db.add_argument("--service", action="append", required=True)
    db.set_defaults(func=run_db)

    api = sub.add_parser("api")
    api.add_argument("--base", required=True)
    api.add_argument("--origin", required=True)
    api.add_argument("--user", required=True)
    api.add_argument("--epoch", required=True)
    api.add_argument("--service", action="append", required=True)
    api.add_argument("--transport", choices=("tcp", "udp"), required=True)
    api.add_argument("--zero-src-port", type=int, required=True)
    api.add_argument("--udp-port", type=int, default=21090)
    api.add_argument("--tcp-port", type=int, default=21080)
    api.add_argument("--client-ip", default="10.213.77.2")
    api.add_argument("--out-of-scope-port", type=int, default=21999)
    api.add_argument("--marker", default="OUT-OF-SCOPE!!!")
    api.set_defaults(func=run_api)

    fixture = sub.add_parser("fixture")
    fixture.add_argument("--server-log", required=True)
    fixture.add_argument("--client-log", required=True)
    fixture.add_argument("--out-of-scope-log", required=True)
    fixture.add_argument("--transport", choices=("tcp", "udp"), required=True)
    fixture.add_argument("--marker", default="OUT-OF-SCOPE!!!")
    fixture.set_defaults(func=run_fixture)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
