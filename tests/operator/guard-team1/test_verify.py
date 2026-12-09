#!/usr/bin/env python3
"""Pure tests for the decoded-API and fixture gates (`verify.py`).

No network is opened and no Core/Guard process is started. Every test feeds
synthetic flow/message rows with the real field names and asserts that a gate
cannot pass vacuously.

The single-service cases are deliberate: the documented first Guard slice holds
one service/one transport per attach plan. TCP and UDP are separate cases, and
both reports are required by the acceptance helper (`test_case_config.py`).

Run: python3 tests/operator/guard-team1/test_verify.py
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import verify  # noqa: E402

EPOCH = "guard-epoch-1"
UDP_PORT = 21090
TCP_PORT = 21080
OUT_PORT = 21999
CLIENT_IP = "10.213.77.2"
ZERO_SRC_PORT = 33417
MARKER = "OUT-OF-SCOPE!!!"
UDP_LENGTHS = (0, 4, 127, 128, 129, 200)
TCP_LENGTHS = (127, 128, 129, 200)

FAILS = 0


def ok(name: str) -> None:
    print(f"ok   {name}")


def bad(name: str, detail: str = "") -> None:
    global FAILS
    FAILS += 1
    print(f"FAIL {name}{(' — ' + detail) if detail else ''}")


def check(condition: bool, name: str, detail: str = "") -> None:
    if condition:
        ok(name)
    else:
        bad(name, detail)


def flow(
    flow_id: str,
    transport: int,
    port: int,
    client_port: int = 40000,
    *,
    service_id: str | None = None,
) -> dict:
    if service_id is None:
        service_id = "guard-udp" if transport == 2 else "guard-tcp"
    return {
        "flow_id": flow_id,
        "service_id": service_id,
        "transport": transport,
        "client": {"ip": CLIENT_IP, "port": client_port},
        "upstream": {"ip": "10.213.77.1", "port": port},
    }


def message(
    flow_id: str,
    transport: int,
    port: int,
    direction: int,
    length: int,
    *,
    sequence: int,
    preview: str | None = None,
    preview_truncated: bool | None = None,
    coverage: str | None = None,
    service_id: str | None = None,
) -> dict:
    if service_id is None:
        service_id = "guard-udp" if transport == 2 else "guard-tcp"
    if preview is None:
        preview = ("A" * min(length, 128)) if transport == 2 else ("B" * min(length, 128))
    if preview_truncated is None:
        preview_truncated = length > 128
    if coverage is None:
        coverage = "partial" if length > 128 else "complete_for_scope"
    return {
        "flow_id": flow_id,
        "service_id": service_id,
        "direction": direction,
        "protocol_id": "raw",
        "body_bytes_seen": length,
        "preview": preview,
        "preview_truncated": preview_truncated,
        "coverage_state": coverage,
        "entire_parse": False,
        "spool_epoch_id": EPOCH,
        "capture_sequence": sequence,
        "_transport": transport,
        "_upstream_port": port,
        "_client_ip": CLIENT_IP,
        "_service_id": service_id,
    }


def context(*, services: tuple[str, ...] = ("guard-tcp",), transport: str = "tcp") -> dict:
    return {
        "epoch": EPOCH,
        "udp_port": UDP_PORT,
        "tcp_port": TCP_PORT,
        "out_of_scope_port": OUT_PORT,
        "client_ip": CLIENT_IP,
        "zero_src_port": ZERO_SRC_PORT,
        "marker": MARKER,
        "services": list(services),
        "transport": transport,
    }


def tcp_dataset() -> tuple[list[dict], list[dict]]:
    flows = [flow("f-tcp", 1, TCP_PORT, 40200)]
    messages: list[dict] = []
    sequence = 1
    for direction in (1, 2):
        for length in TCP_LENGTHS:
            messages.append(
                message("f-tcp", 1, TCP_PORT, direction, length, sequence=sequence)
            )
            sequence += 1
    return flows, messages


def udp_dataset() -> tuple[list[dict], list[dict]]:
    flows = [
        flow("f-udp", 2, UDP_PORT, 40100),
        flow("f-udp0", 2, UDP_PORT, ZERO_SRC_PORT),
    ]
    messages: list[dict] = []
    sequence = 1
    for direction in (1, 2):
        for length in UDP_LENGTHS:
            messages.append(
                message(
                    "f-udp0" if length == 0 else "f-udp",
                    2,
                    UDP_PORT,
                    direction,
                    length,
                    sequence=sequence,
                )
            )
            sequence += 1
    return flows, messages


def evaluate(flows, messages, *, services=("guard-tcp",), transport="tcp"):
    return verify.evaluate_api(
        flows, messages, context(services=services, transport=transport)
    )


def test_flow_id_key() -> None:
    check(
        verify.flow_id_of({"flow_id": "real", "id": "legacy"}) == "real",
        "I1 flow_id is read from the real key",
    )
    check(
        verify.flow_id_of({"id": "legacy"}) == "legacy",
        "I1 legacy id is a fallback only",
    )
    check(verify.flow_id_of({}) is None, "I1 a missing id is None")


def test_tcp_dataset_passes() -> None:
    flows, messages = tcp_dataset()
    gates, detail = evaluate(flows, messages)
    failed = [name for name, value in gates.items() if not value]
    check(not failed, "F1 a complete TCP case passes every TCP gate", ", ".join(failed))
    check(detail["messages"] == len(messages), "F1 message count is reported")
    check("udp_len_0" not in gates, "F1 a TCP case does not require UDP length gates")
    check(
        "udp_zero_flow_distinct" not in gates,
        "F1 a TCP case does not require the zero-byte UDP flow",
    )


def test_udp_dataset_passes() -> None:
    flows, messages = udp_dataset()
    gates, _detail = evaluate(flows, messages, services=("guard-udp",), transport="udp")
    failed = [name for name, value in gates.items() if not value]
    check(not failed, "F1 a complete UDP case passes every UDP gate", ", ".join(failed))
    check(
        "tcp_binary_direction" not in gates,
        "F1 a UDP case does not require the TCP binary gate",
    )


def test_empty_dataset_fails_non_vacuously() -> None:
    gates, _ = evaluate([], [], transport="tcp")
    check(gates.get("records_present") is False, "I1 empty data fails records_present")
    for gate in (
        "tcp_binary_direction",
        "no_full_stream_claim",
        "no_out_of_scope_capture",
        "guard_capture_identity",
        "fixture_identity",
        "service_scope",
        "expected_services_present",
        "transport_scope",
    ):
        check(gates.get(gate) is False, f"I1 {gate} fails on empty data")


def test_missing_129_not_satisfied_by_200() -> None:
    flows, messages = udp_dataset()
    kept = [m for m in messages if not (
        m["_transport"] == 2 and m["body_bytes_seen"] == 129
    )]
    gates, _ = evaluate(flows, kept, services=("guard-udp",), transport="udp")
    check(gates.get("udp_len_129") is False, "I1 the 200-byte row cannot satisfy 129")
    check(gates.get("udp_len_200") is True, "I1 the 200-byte row still satisfies 200")


def test_zero_byte_record_must_exist() -> None:
    flows, messages = udp_dataset()
    kept = [m for m in messages if not (
        m["_transport"] == 2 and m["body_bytes_seen"] == 0
    )]
    gates, _ = evaluate(flows, kept, services=("guard-udp",), transport="udp")
    check(gates.get("udp_len_0") is False, "I1 a missing zero-byte record fails")
    check(
        gates.get("udp_zero_flow_distinct") is True,
        "I1 the zero-byte flow is independent of its message row",
    )


def test_zero_byte_flow_must_be_distinct() -> None:
    flows, messages = udp_dataset()
    collapsed = [
        flow("f-udp", 2, UDP_PORT, 40100) if f["flow_id"] == "f-udp0" else f
        for f in flows
    ]
    gates, _ = evaluate(collapsed, messages, services=("guard-udp",), transport="udp")
    check(
        gates.get("udp_zero_flow_distinct") is False,
        "I1 a shared zero-byte flow fails the distinctness gate",
    )


def test_preview_length_is_exact() -> None:
    flows, messages = udp_dataset()
    for m in messages:
        if m["_transport"] == 2 and m["body_bytes_seen"] == 129:
            m["preview"] = "A" * 200  # too long for the 128-byte bound
    gates, _ = evaluate(flows, messages, services=("guard-udp",), transport="udp")
    check(gates.get("udp_preview_bound") is False, "I1 an oversized preview fails")


def test_coverage_truthfulness() -> None:
    flows, messages = udp_dataset()
    for m in messages:
        if m["_transport"] == 2 and m["body_bytes_seen"] == 129:
            m["coverage_state"] = "complete_for_scope"  # a lie: 1 byte was cut
    gates, _ = evaluate(flows, messages, services=("guard-udp",), transport="udp")
    check(
        gates.get("udp_len_129") is False,
        "I1 a truncated datagram must not claim complete coverage",
    )


def test_out_of_scope_capture_is_rejected() -> None:
    flows, messages = udp_dataset()
    flows.append(flow("f-out", 2, OUT_PORT, 40300, service_id="guard-udp"))
    messages.append(
        message(
            "f-out",
            2,
            OUT_PORT,
            1,
            16,
            sequence=999,
            preview=MARKER,
            service_id="guard-udp",
        )
    )
    gates, _ = evaluate(flows, messages, services=("guard-udp",), transport="udp")
    check(
        gates.get("no_out_of_scope_capture") is False,
        "I1 a captured out-of-scope tuple fails the gate",
    )
    check(
        gates.get("service_scope") is True,
        "F2 an out-of-scope row labelled with the expected service is still rejected",
    )


def test_foreign_service_fails() -> None:
    flows, messages = tcp_dataset()
    for m in messages:
        m["_service_id"] = "other"
        m["service_id"] = "other"
    flows[0]["service_id"] = "other"
    gates, _ = evaluate(flows, messages)
    check(
        gates.get("service_scope") is False,
        "F2 a dataset wholly owned by a foreign service fails service_scope",
    )
    check(
        gates.get("expected_services_present") is False,
        "F2 a missing expected service fails expected_services_present",
    )

    # One foreign row among otherwise valid rows must fail too, even when the
    # expected service still has rows and the ports/lengths are valid.
    flows, messages = tcp_dataset()
    flows.append(flow("f-foreign", 1, TCP_PORT, 40400, service_id="other"))
    messages.append(
        message("f-foreign", 1, TCP_PORT, 1, 127, sequence=900, service_id="other")
    )
    gates, _ = evaluate(flows, messages)
    check(
        gates.get("service_scope") is False,
        "F2 one foreign-service row fails service_scope",
    )
    check(
        gates.get("expected_services_present") is True,
        "F2 the expected service still has rows in the mixed dataset",
    )


def test_wrong_transport_row_fails() -> None:
    flows, messages = tcp_dataset()
    flows.append(flow("f-udp", 2, UDP_PORT, 40100, service_id="guard-tcp"))
    messages.append(
        message("f-udp", 2, UDP_PORT, 1, 4, sequence=800, service_id="guard-tcp")
    )
    gates, _ = evaluate(flows, messages)
    check(
        gates.get("transport_scope") is False,
        "F2 a UDP row in a TCP case fails transport_scope",
    )


def test_missing_expected_service_fails() -> None:
    flows, messages = tcp_dataset()
    gates, _ = evaluate(
        flows, messages, services=("guard-tcp", "guard-udp"), transport="tcp"
    )
    check(
        gates.get("service_scope") is True,
        "F2 every returned row is still in the expected set",
    )
    check(
        gates.get("expected_services_present") is False,
        "F2 a declared-but-absent expected service fails",
    )


def test_epoch_and_sequence_are_required() -> None:
    flows, messages = udp_dataset()
    messages[0]["spool_epoch_id"] = "other-epoch"
    gates, _ = evaluate(flows, messages, services=("guard-udp",), transport="udp")
    check(
        gates.get("guard_capture_identity") is False,
        "I1 a foreign epoch fails the capture-identity gate",
    )

    flows, messages = udp_dataset()
    messages[0]["capture_sequence"] = 0
    gates, _ = evaluate(flows, messages, services=("guard-udp",), transport="udp")
    check(
        gates.get("guard_capture_identity") is False,
        "I1 a zero capture sequence fails the capture-identity gate",
    )


def test_run_api_passes_services_and_attach_preserves_service_id() -> None:
    flows = [flow("f-tcp", 1, TCP_PORT, 40200, service_id="guard-tcp")]
    messages = [
        message("f-tcp", 1, TCP_PORT, 1, 127, sequence=1, service_id="guard-tcp")
    ]
    captured: dict = {}
    original = (verify._login, verify._request, verify.evaluate_api, sys.stdin)
    try:
        verify._login = lambda *a, **k: "token"  # noqa: ARG005
        verify._request = lambda url, **k: (  # noqa: ARG005
            {"items": flows}
            if url.endswith("/traffic/flows?limit=100")
            else {"items": messages}
        )

        def fake_evaluate(fetched_flows, fetched_messages, ctx):
            captured["flows"] = fetched_flows
            captured["messages"] = fetched_messages
            captured["ctx"] = ctx
            return {"ok": True}, {}

        verify.evaluate_api = fake_evaluate
        sys.stdin = io.StringIO("lab-password\n")
        args = argparse.Namespace(
            base="http://127.0.0.1:1234",
            origin="https://localhost:1234",
            user="lab-admin",
            epoch=EPOCH,
            zero_src_port=ZERO_SRC_PORT,
            udp_port=UDP_PORT,
            tcp_port=TCP_PORT,
            client_ip=CLIENT_IP,
            out_of_scope_port=OUT_PORT,
            marker=MARKER,
            service=["guard-tcp"],
            transport="tcp",
        )
        with contextlib.redirect_stdout(io.StringIO()):
            rc = verify.run_api(args)
    finally:
        verify._login, verify._request, verify.evaluate_api, sys.stdin = original

    check(rc == 0, "F2 run_api returns the evaluated result")
    check(
        captured["ctx"].get("services") == ["guard-tcp"],
        "F2 run_api passes --service into the evaluation context",
    )
    check(
        captured["ctx"].get("transport") == "tcp",
        "F2 run_api passes --transport into the evaluation context",
    )
    check(
        captured["messages"][0].get("_service_id") == "guard-tcp",
        "F2 _attach preserves the flow service_id on every message",
    )


def test_cli_parses_service_and_transport() -> None:
    captured: dict = {}
    original = verify.run_api

    def fake_run_api(args):
        captured["args"] = args
        return 0

    try:
        verify.run_api = fake_run_api
        rc = verify.main(
            [
                "api",
                "--base",
                "http://127.0.0.1:1234",
                "--origin",
                "https://localhost:1234",
                "--user",
                "lab-admin",
                "--epoch",
                EPOCH,
                "--zero-src-port",
                str(ZERO_SRC_PORT),
                "--service",
                "guard-tcp",
                "--transport",
                "tcp",
            ]
        )
    finally:
        verify.run_api = original
    check(rc == 0, "F2 the api CLI accepts --service and --transport")
    check(
        captured["args"].service == ["guard-tcp"],
        "F2 the parsed api service list is the case service",
    )
    check(captured["args"].transport == "tcp", "F2 the parsed api transport is the case")


def _fixture_logs(root: Path, *, transport: str) -> tuple[Path, Path, Path]:
    blob = b"abcd"
    server = root / "server.jsonl"
    client = root / "client.jsonl"
    out = root / "out.jsonl"
    out_blob = (MARKER + "abcd").encode()
    server.write_text(
        json.dumps(
            {
                "event": "recv",
                "transport": transport,
                "scope": "in_scope",
                "len": len(blob),
                "sha256": verify._digest(blob),
            }
        )
        + "\n"
        + json.dumps(
            {
                "event": "recv",
                "transport": "udp",
                "scope": "out_of_scope",
                "len": len(out_blob),
                "sha256": verify._digest(out_blob),
            }
        )
        + "\n",
        encoding="utf-8",
    )
    client.write_text(
        json.dumps(
            {
                "event": "exchange",
                "transport": transport,
                "scope": "in_scope",
                "len": len(blob),
                "sha256": verify._digest(blob),
                "ok": True,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    out.write_text(
        json.dumps(
            {
                "event": "sent",
                "transport": "udp",
                "scope": "out_of_scope",
                "len": len(out_blob),
                "sha256": verify._digest(out_blob),
            }
        )
        + "\n"
        + json.dumps(
            {
                "event": "exchange",
                "transport": "udp",
                "scope": "out_of_scope",
                "len": len(out_blob),
                "sha256": verify._digest(out_blob),
                "ok": True,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    return server, client, out


def test_fixture_out_of_scope_sent_is_required() -> None:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        server = root / "server.jsonl"
        client = root / "client.jsonl"
        blob = (MARKER + "abcd").encode()
        server.write_text(
            json.dumps(
                {
                    "event": "recv",
                    "transport": "udp",
                    "scope": "out_of_scope",
                    "len": len(blob),
                    "sha256": verify._digest(blob),
                }
            )
            + "\n",
            encoding="utf-8",
        )
        # No out_of_scope "sent" row: the gate must fail.
        client.write_text(
            json.dumps({"event": "finished", "failures": 0}) + "\n",
            encoding="utf-8",
        )
        out = root / "out.jsonl"
        out.write_text(
            json.dumps({"event": "finished", "failures": 0}) + "\n",
            encoding="utf-8",
        )
        args = type(
            "Args",
            (),
            {
                "server_log": str(server),
                "client_log": str(client),
                "out_of_scope_log": str(out),
                "marker": MARKER,
                "transport": "udp",
            },
        )()
        with contextlib.redirect_stdout(io.StringIO()):
            rc = verify.run_fixture(args)
        check(rc == 1, "I1 fixture gate fails without an out-of-scope send")


def test_fixture_udp_requires_zero_byte_and_tcp_does_not() -> None:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        server, client, out = _fixture_logs(root, transport="tcp")
        gates, _detail = verify.evaluate_fixture(
            verify._read_jsonl(server),
            verify._read_jsonl(client),
            verify._read_jsonl(out),
            transport="tcp",
        )
        check(
            "udp_zero_byte_received" not in gates,
            "F1 a TCP fixture case does not require a zero-byte UDP datagram",
        )
        check(
            all(gates.values()),
            "F1 a TCP fixture case passes its remaining gates",
        )

        server, client, out = _fixture_logs(root, transport="udp")
        gates, _detail = verify.evaluate_fixture(
            verify._read_jsonl(server),
            verify._read_jsonl(client),
            verify._read_jsonl(out),
            transport="udp",
        )
        check(
            gates.get("udp_zero_byte_received") is False,
            "F1 a UDP fixture case requires the zero-byte datagram",
        )


def main() -> int:
    tests = [
        test_flow_id_key,
        test_tcp_dataset_passes,
        test_udp_dataset_passes,
        test_empty_dataset_fails_non_vacuously,
        test_missing_129_not_satisfied_by_200,
        test_zero_byte_record_must_exist,
        test_zero_byte_flow_must_be_distinct,
        test_preview_length_is_exact,
        test_coverage_truthfulness,
        test_out_of_scope_capture_is_rejected,
        test_foreign_service_fails,
        test_wrong_transport_row_fails,
        test_missing_expected_service_fails,
        test_epoch_and_sequence_are_required,
        test_run_api_passes_services_and_attach_preserves_service_id,
        test_cli_parses_service_and_transport,
        test_fixture_out_of_scope_sent_is_required,
        test_fixture_udp_requires_zero_byte_and_tcp_does_not,
    ]
    for test in tests:
        test()
    if FAILS:
        print(f"verify tests: {FAILS} failed")
        return 1
    print(f"verify tests: {len(tests)} passed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
