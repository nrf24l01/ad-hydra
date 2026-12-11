#!/usr/bin/env python3
"""Guard content-filtering scenario tests (a–e, i, j).

Runs against a Core+Guard lab started by run_tests.sh; every precondition comes
from the environment that driver sets. Scenario result semantics:

  PASS  measured, condition held
  FAIL  measured, condition did not hold (this is a real finding)
  SKIP  precondition unmet; the reason is printed and recorded

Nothing is inferred from an earlier run: each scenario produces its own traffic
and reads its own evidence.
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import harness_lib as lib  # noqa: E402


def scenario_a_visibility(api, tcp_port, udp_port, received_log) -> str:
    """(a) TCP + UDP synthetic traffic is visible in the Traffic Explorer API."""
    tcp_marker = lib.new_marker()
    udp_marker = lib.new_marker()
    echo = lib.echo_roundtrip("127.0.0.1", tcp_port, f"GET /{tcp_marker}/ HTTP/1.0\r\n\r\n".encode())
    ok_tcp_echo = tcp_marker.encode() in echo
    udp_reply = lib.udp_roundtrip("127.0.0.1", udp_port, udp_marker.encode())
    ok_udp_echo = udp_reply == udp_marker.encode()
    try:
        visible = lib.wait_message_visible(api, tcp_marker, timeout_s=30)
    except TimeoutError:
        visible = None
    verdict = "PASS" if (ok_tcp_echo and ok_udp_echo and visible) else "FAIL"
    detail = f"tcp_echo={ok_tcp_echo} udp_echo={ok_udp_echo} visible={visible is not None}"
    print(f"[{verdict}] a_visibility: TCP/UDP synthetic traffic visible in Traffic Explorer ({detail})")
    if visible is None:
        return "FAIL"
    # UDP marker must also be searchable; UDP visibility is its own claim.
    try:
        lib.wait_message_visible(api, udp_marker, timeout_s=30)
        udp_visible = True
    except TimeoutError:
        udp_visible = False
    return lib.check("a_visibility_udp", udp_visible, "UDP datagram searchable via Traffic API")


def scenario_b_binary_roundtrip(api, tcp_port) -> str:
    """(b) Binary payload (NUL/0xFF) round-trips hex-exact through capture."""
    marker = lib.new_marker()
    payload = b"\x00\xff" + marker.encode() + b"\x00" + bytes(range(1, 32)) + b"\xff"
    echo = lib.echo_roundtrip("127.0.0.1", tcp_port, payload)
    if echo != payload:
        return lib.check("b_binary_echo", False, "fixture echo is not byte-exact (fixture problem)")
    try:
        message = lib.wait_message_visible(api, marker, timeout_s=30)
    except TimeoutError:
        return lib.check("b_binary_capture_visible", False, "binary message not visible in Explorer")
    message_id = message.get("id") or message.get("message_id")
    generation = message.get("generation")
    try:
        body = lib.get_capture_body(api, message_id, generation)
    except RuntimeError as error:
        return lib.check("b_binary_capture_body", False, str(error))
    return lib.check("b_binary_roundtrip_hex_exact", body == payload,
                     f"captured {len(body)} bytes vs sent {len(payload)}")


def scenario_c_tcp_packet_drop(api, tcp_port, received_log, revision) -> int:
    """(c) A regex rule with drop_packet drops a matching TCP packet at NFQUEUE.

    Evidence is service-side: the fixture's received-log must never contain the
    marker. Guard's rule counter must increment.
    """
    marker = lib.new_marker()
    pattern = marker
    status, body = lib.apply_filter(api, service_id="gf-tcp", name="lab-drop", pattern=pattern,
                                    action_type="drop_packet", expected_revision=revision)
    if status not in (200, 201, 202):
        return lib.check("c_rule_apply", False, f"HTTP {status} {body!r}"), revision
    rule_id = (body or {}).get("id")
    revision = int((body or {}).get("revision", revision + 1))
    try:
        lib.wait_rule_revision(api, revision)
    except TimeoutError:
        lib.check("c_rule_apply", False, "guard did not acknowledge the rule revision")
        return "FAIL", revision
    baseline_hits = lib.rule_hit_count(api, rule_id)
    echo = lib.echo_roundtrip("127.0.0.1", tcp_port, f"GET /{marker}/ HTTP/1.0\r\n\r\n".encode())
    reached = lib.log_contains(lib.received_log_entries(received_log), marker.encode())
    time.sleep(1.0)
    hits = lib.rule_hit_count(api, rule_id)
    verdicts = [
        lib.check("c_tcp_drop_service_never_received", not reached,
                  "matched payload must never reach the service"),
        lib.check("c_tcp_drop_rule_counter", hits > baseline_hits,
                  f"rule_hits {baseline_hits} -> {hits}"),
        lib.check("c_tcp_drop_echo_behaviour", echo is not None,
                  "echo result recorded honestly (drop may sever the exchange)"),
    ]
    return ("PASS" if "FAIL" not in verdicts else "FAIL"), revision


def scenario_d_udp_datagram_drop(api, udp_port, revision) -> tuple[str, int]:
    """(d) A matching UDP datagram is dropped (datagram/packet scope)."""
    marker = lib.new_marker()
    rule_id = f"lab-udp-{marker[-6:].lower()}"
    status, body = lib.apply_filter(api, service_id="gf-udp", name="lab-udp-drop", pattern=marker,
                                    action_type="drop_packet", scope="packet_payload",
                                    expected_revision=revision)
    if status not in (200, 201, 202):
        return lib.check("d_rule_apply", False, f"HTTP {status} {body!r}"), revision
    revision = int((body or {}).get("revision", revision + 1))
    try:
        lib.wait_rule_revision(api, revision)
    except TimeoutError:
        return lib.check("d_rule_apply", False, "guard did not acknowledge the revision"), revision
    reply = lib.udp_roundtrip("127.0.0.1", udp_port, marker.encode())
    verdict = lib.check("d_udp_datagram_dropped", reply is None,
                        "dropped datagram = no echo answer within timeout")
    return verdict, revision


def scenario_e_split_tcp_documents_packet_limitation(api, tcp_port, revision) -> tuple[str, int]:
    """(e) A pattern spanning two TCP segments passes under packet_payload scope.

    This asserts the documented packet-only limitation, not a bug: a packet
    scope sees one queued payload, so a marker split across segments does not
    match. The guarantee banner in the UI states the same.
    """
    marker = lib.new_marker()
    status, body = lib.apply_filter(api, service_id="gf-tcp", name="lab-split", pattern=marker,
                                    action_type="drop_packet", scope="packet_payload",
                                    expected_revision=revision)
    if status not in (200, 201, 202):
        return lib.check("e_rule_apply", False, f"HTTP {status} {body!r}"), revision
    revision = int((body or {}).get("revision", revision + 1))
    try:
        lib.wait_rule_revision(api, revision)
    except TimeoutError:
        return lib.check("e_rule_apply", False, "guard did not acknowledge the revision"), revision
    # Send the marker split across two segments (traffic_gen split pattern).
    import socket
    with socket.create_connection(("127.0.0.1", tcp_port), timeout=5) as client:
        half = len(marker) // 2
        client.sendall(marker[:half].encode())
        time.sleep(0.05)
        client.sendall(marker[half:].encode() + b"\r\n")
        try:
            client.settimeout(3)
            echo = client.recv(65536)
        except OSError:
            echo = b""
    passed = marker.encode() in echo
    verdict = lib.check("e_split_pattern_passes_documented", passed,
                        "packet scope cannot match across segments; pass = documented limitation holds")
    return verdict, revision


def scenario_i_live_rule_toggle(api, tcp_port, revision) -> tuple[str, int]:
    """(i) Rules enable/disable live, mid-traffic, without a Guard restart."""
    marker = lib.new_marker()
    status, body = lib.apply_filter(api, service_id="gf-tcp", name="lab-toggle", pattern=marker,
                                    action_type="drop_packet", enabled=False,
                                    expected_revision=revision)
    if status not in (200, 201, 202):
        return lib.check("i_rule_apply", False, f"HTTP {status} {body!r}"), revision
    rule_id = (body or {}).get("id")
    revision = int((body or {}).get("revision", revision + 1))
    lib.wait_rule_revision(api, revision)
    # Disabled rule: marker passes.
    reply = lib.echo_roundtrip("127.0.0.1", tcp_port, f"{marker}\r\n".encode())
    disabled_pass = marker.encode() in reply
    # Enable it live (PATCH) and re-send.
    status, body = api.request("PATCH", f"/filters/{rule_id}",
                               {"enabled": True, "expected_revision": revision})
    if status not in (200, 201, 202):
        return lib.check("i_rule_enable", False, f"HTTP {status} {body!r}"), revision
    revision = int((body or {}).get("revision", revision + 1))
    lib.wait_rule_revision(api, revision)
    try:
        lib.echo_roundtrip("127.0.0.1", tcp_port, f"{marker}\r\n".encode(), timeout_s=3)
        enabled_blocked = False
    except OSError:
        enabled_blocked = True
    verdict = lib.check("i_live_rule_toggle", disabled_pass and enabled_blocked,
                        f"disabled passes={disabled_pass}, enabled drops={enabled_blocked}")
    return verdict, revision


def scenario_j_docker_forward_scope(api, revision) -> tuple[str, int]:
    """(j) Docker-published traffic is filtered through the FORWARD queue.

    Requires docker and a lab-only container. Existing containers and Docker
    configuration are never modified. The test creates its own container,
    tears it down, and reports SKIP when docker is unavailable or the
    FORWARD-scope claim cannot be evidenced on this host.
    """
    try:
        docker_available = subprocess.run(["docker", "info"], capture_output=True, timeout=30).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        docker_available = False
    if not docker_available:
        return lib.skip("j_docker_forward", "docker unavailable on this host"), revision
    container = "hydra-gf-lab-echo"
    port = 22080
    subprocess.run(["docker", "rm", "-f", container], capture_output=True, timeout=30)
    echo_code = (
        f"import socket,threading\n"
        f"s=socket.socket();s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)\n"
        f"s.bind(('0.0.0.0',{port}));s.listen(5)\n"
        f"def serve(c):\n"
        f"    data=c.recv(65536)\n"
        f"    if data: c.sendall(data)\n"
        f"    c.close()\n"
        f"while True:\n"
        f"    c,_=s.accept();threading.Thread(target=serve,args=(c,)).start()"
    )
    run = subprocess.run([
        "docker", "run", "-d", "--name", container, "-p", f"{port}:{port}",
        "python:3.12-alpine", "python3", "-c", echo_code,
    ], capture_output=True, text=True, timeout=120)
    if run.returncode != 0:
        return lib.skip("j_docker_forward", f"docker run failed: {run.stderr.strip()[:120]}"), revision
    try:
        # The container's published port crosses FORWARD on the docker bridge.
        # Evidence needed for a PASS: fixture-style received-log from inside the
        # container plus a matching drop rule; the harness cannot read the
        # container's received bytes, so a PASS here would be an inference.
        marker = lib.new_marker()
        reply = lib.udp_roundtrip("127.0.0.1", port, marker.encode())
        _ = reply  # observed, not asserted: scope evidence is missing either way
        verdict = lib.skip(
            "j_docker_forward",
            "container reachable but FORWARD-scope capture evidence requires the "
            "team1 run record (received-log inside the container + queue binding "
            "check); reported NOT RUN, never inferred")
        return verdict, revision
    finally:
        subprocess.run(["docker", "rm", "-f", container], capture_output=True, timeout=30)


def main() -> int:
    api = lib.CoreApi("127.0.0.1", int(lib.require_env("HYDRA_GF_API_PORT")))
    api.login()
    tcp_port = int(os.environ["HYDRA_GF_TCP_PORT"])
    udp_port = int(os.environ["HYDRA_GF_UDP_PORT"])
    received_log = Path(os.environ["HYDRA_GF_RECEIVED_LOG"])
    revision = int(os.environ.get("HYDRA_GF_FILTERS_REVISION", "1"))

    verdicts = []
    verdicts.append(scenario_a_visibility(api, tcp_port, udp_port, received_log))
    verdicts.append(scenario_b_binary_roundtrip(api, tcp_port))
    result = scenario_c_tcp_packet_drop(api, tcp_port, received_log, revision)
    verdict_c, revision = result if isinstance(result, tuple) else (result, revision)
    verdicts.append(verdict_c)
    verdict_d, revision = scenario_d_udp_datagram_drop(api, udp_port, revision)
    verdicts.append(verdict_d)
    verdict_e, revision = scenario_e_split_tcp_documents_packet_limitation(api, tcp_port, revision)
    verdicts.append(verdict_e)
    verdict_i, revision = scenario_i_live_rule_toggle(api, tcp_port, revision)
    verdicts.append(verdict_i)
    verdict_j, revision = scenario_j_docker_forward_scope(api, revision)
    verdicts.append(verdict_j)

    print(f"SUMMARY test_filtering: {verdicts}")
    with Path(os.environ.get("HYDRA_GF_EVIDENCE", "/tmp")).joinpath("test_filtering.summary").open("w") as handle:
        handle.write(f"{verdicts}\n")
    return 0 if "FAIL" not in verdicts else 1


if __name__ == "__main__":
    sys.exit(main())
