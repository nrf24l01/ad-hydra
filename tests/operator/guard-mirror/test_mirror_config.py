#!/usr/bin/env python3
"""Pure tests for the mirror config renderer/validator (no sockets, no lab).

Run: python3 tests/operator/guard-mirror/test_mirror_config.py
"""

from __future__ import annotations

import json
import sys
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
TEAM1 = HERE.parent / "guard-team1"
sys.path.insert(0, str(HERE))

import mirror_config as mc  # noqa: E402

FAILS = 0
CHECKS = 0


def ok(_label: str) -> None:
    global CHECKS
    CHECKS += 1


def bad(label: str, detail: str = "") -> None:
    global FAILS
    FAILS += 1
    print(f"FAIL {label}{(': ' + detail) if detail else ''}")


def expect(condition: bool, label: str, detail: str = "") -> None:
    if condition:
        ok(label)
    else:
        bad(label, detail)


def expect_eq(actual, want, label: str) -> None:
    expect(actual == want, label, f"got {actual!r}, want {want!r}")


OBJECT_SHA = "013e95e4b61d0f7d8c5cdee698c56b7b9c28767a08e0d8fac2af096b36dab410"
LAB = "/root/hydra-mirror-20261205T120000Z-abcd1234"
TOKEN = "abcd1234"


def render(case: str) -> tuple[str, str]:
    return mc.render(  # type: ignore[attr-defined]
        case,
        lab_root=LAB,
        lab_uid=0,
        token=TOKEN,
        object_sha=OBJECT_SHA,
        veth="vm-abcd1234s",
        subnet="10.213.77",
    )


def test_off_template() -> None:
    guard, core = render("mirror-off")
    text = tomllib.loads(guard)
    expect_eq(text["mirror"]["enabled"], False, "off: mirror disabled")
    expect("mirror_trust" not in text, "off: no mirror_trust block (shipped default)")
    expect_eq(text["mirror"]["workers"], 2, "off: workers 2")
    expect_eq(text["mirror"]["archive_root"], f"{LAB}/guard/mirror", "off: archive root")
    services = text["snapshot"]["services"]
    expect_eq(len(services), 1, "off: exactly one service")
    expect_eq(services[0]["id"], "guard-tcp", "off: guard-tcp service")
    backend = services[0]["backend"]
    expect_eq(backend["service_ports"], [21080], "off: tcp service port")
    expect_eq(backend["inspection_mode"], "observe", "off: observe mode")
    expect_eq(backend["on_unavailable"], "allow", "off: on_unavailable allow")
    expect("21090" not in guard, "off: no UDP service port in the Guard config")
    expect("guard-udp" not in guard, "off: no UDP service id in the Guard config")

    snapshot = json.loads(core)
    expect_eq(snapshot["revision"], 1, "off: core snapshot revision")
    expect_eq(len(snapshot["services"]), 1, "off: core one service")
    expect_eq(snapshot["services"][0]["id"], "guard-tcp", "off: core service id")
    expect_eq(
        snapshot["services"][0]["backend"]["service_ports"], [21080],
        "off: core service port",
    )


def test_archive_template() -> None:
    for case, service, port, transport in (
        ("mirror-archive-tcp", "guard-tcp", 21080, "tcp"),
        ("mirror-archive-udp", "guard-udp", 21090, "udp"),
    ):
        guard, core = render(case)
        text = tomllib.loads(guard)
        expect_eq(text["mirror"]["enabled"], True, f"{case}: mirror enabled")
        expect_eq(text["mirror"]["workers"], 2, f"{case}: workers 2")
        trust = text["mirror_trust"]
        expect_eq(trust["archive_root"], text["mirror"]["archive_root"],
                  f"{case}: trust root equals mirror root")
        expect_eq(trust["lab_mode"], False, f"{case}: lab_mode false (no collector in M1)")
        expect_eq(trust["workers"], 2, f"{case}: trust workers 2")
        expect_eq(trust.get("collectors") or [], [], f"{case}: no collectors")
        expect_eq(trust.get("opposing") or [], [], f"{case}: no opposing endpoints")
        expect_eq(text["socket"], f"{LAB}/run/guard.sock", f"{case}: lab socket")
        expect_eq(text["socket_mode"], 0o600, f"{case}: socket mode 0600")
        expect_eq(text["allowed_core_uid"], 0, f"{case}: allowed_core_uid root")
        expect_eq(text["instance_id"], f"guard-mirror-{TOKEN}", f"{case}: instance id")
        expect_eq(text["kernel"]["expected_object_sha256"], OBJECT_SHA,
                  f"{case}: object pin")
        expect_eq(text["capture"]["enabled"], True, f"{case}: capture enabled")
        expect_eq(text["capture"]["preview_bytes"], 128, f"{case}: preview 128")
        services = text["snapshot"]["services"]
        expect_eq(len(services), 1, f"{case}: exactly one service")
        expect_eq(services[0]["id"], service, f"{case}: service id")
        expect_eq(services[0]["transport"], transport, f"{case}: service transport")
        expect_eq(services[0]["backend"]["service_ports"], [port], f"{case}: port")
        other_port = 21090 if port == 21080 else 21080
        other_service = "guard-udp" if service == "guard-tcp" else "guard-tcp"
        expect(str(other_port) not in guard, f"{case}: no foreign port")
        expect(other_service not in guard, f"{case}: no foreign service id")
        snapshot = json.loads(core)
        expect_eq(snapshot["services"][0]["id"], service, f"{case}: core service id")
        expect_eq(snapshot["services"][0]["transport"], transport,
                  f"{case}: core transport")


def test_deterministic() -> None:
    for case in mc.CASES:
        first = render(case)
        second = render(case)
        expect(first == second, f"{case}: render is deterministic")


def test_check_accepts_and_rejects() -> None:
    for case in mc.CASES:
        guard, core = render(case)
        gates, detail = mc.check(case, guard, core)
        expect(all(gates.values()), f"{case}: rendered pair passes check",
               str({k: v for k, v in gates.items() if not v}) + str(detail))

    # Mismatched archive roots.
    guard, core = render("mirror-archive-tcp")
    broken = guard.replace(f'{LAB}/guard/mirror"\nworkers = 2\n\n[mirror_trust]',
                           f'{LAB}/guard/elsewhere"\nworkers = 2\n\n[mirror_trust]')
    expect(broken != guard, "fixture: archive root was rewritten")
    gates, _ = mc.check("mirror-archive-tcp", broken, core)
    expect(gates.get("guard_trust_root_matches") is False,
           "mismatched trust root is rejected")

    # A second service.
    text = tomllib.loads(guard)
    two = guard.replace(
        '[snapshot]\nrevision = 1',
        '[snapshot]\nrevision = 1\n\n[[snapshot.services]]\n'
        'id = "guard-extra"\ntransport = "tcp"\nprotocol_id = "raw"\n'
        'enabled = true\nretain_history = true\n\n[snapshot.services.backend]\n'
        'kind = "guard"\ninterfaces = ["vm-abcd1234s"]\n'
        'local_addresses = ["10.213.77.1"]\nservice_ports = [21081]\n'
        'inspection_mode = "observe"\non_unavailable = "allow"',
    )
    expect(len(tomllib.loads(two)["snapshot"]["services"]) == 2,
           "fixture: two services")
    gates, _ = mc.check("mirror-archive-tcp", two, core)
    expect(gates.get("guard_one_service") is False, "second service is rejected")
    expect(bool(text), "fixture: original parsed")

    # A foreign port smuggled into the selection.
    foreign = guard.replace("service_ports = [21080]", "service_ports = [21080, 21090]")
    gates, _ = mc.check("mirror-archive-tcp", foreign, core)
    expect(gates.get("guard_service_port") is False, "foreign service port rejected")

    # Off case with the trust block present must be rejected: it is not the
    # shipped default shape.
    off_guard, off_core = render("mirror-off")
    with_trust = off_guard + (
        "\n[mirror_trust]\nlab_mode = false\n"
        f'archive_root = "{LAB}/guard/mirror"\nworkers = 2\n'
    )
    gates, _ = mc.check("mirror-off", with_trust, off_core)
    expect(gates.get("guard_trust_block_expected") is False,
           "off case rejects a trust block")

    # Archive case without the trust block must be rejected.
    tcp_guard, tcp_core = render("mirror-archive-tcp")
    stripped = tcp_guard.split("\n[mirror_trust]")[0] + "\n"
    gates, _ = mc.check("mirror-archive-tcp", stripped, tcp_core)
    expect(gates.get("guard_trust_block_expected") is False,
           "archive case requires the trust block")

    # Core snapshot drift: wrong transport, wrong port, foreign service.
    snapshot = json.loads(tcp_core)
    snapshot["services"][0]["transport"] = "udp"
    gates, _ = mc.check("mirror-archive-tcp", tcp_guard, json.dumps(snapshot))
    expect(gates.get("core_transport_matches") is False,
           "core transport drift rejected")
    snapshot = json.loads(tcp_core)
    snapshot["services"][0]["backend"]["service_ports"] = [21090]
    gates, _ = mc.check("mirror-archive-tcp", tcp_guard, json.dumps(snapshot))
    expect(gates.get("core_service_port") is False, "core port drift rejected")
    gates, _ = mc.check("mirror-archive-tcp", tcp_guard, json.dumps({"services": []}))
    expect(gates.get("core_one_service") is False, "empty core snapshot rejected")

    # Malformed inputs never raise out of check.
    gates, _ = mc.check("mirror-archive-tcp", "not = [toml", "{}")
    expect(gates.get("guard_toml_parse") is False, "invalid TOML reported, not raised")
    expect(gates.get("core_json_parse") is True, "valid but wrong JSON still parses")


def test_case_lookup_and_bounds() -> None:
    expect_eq(len(mc.CASES), 3, "three cases")
    expect_eq(mc.case_spec("mirror-off")["mirror_enabled"], False, "off is disabled")
    expect_eq(mc.case_spec("mirror-archive-udp")["port"], 21090, "udp port")
    for unknown in ("mirror", "archive", "", "mirror-archive-icmp"):
        try:
            mc.case_spec(unknown)
        except ValueError:
            ok(f"unknown case refused: {unknown!r}")
        else:
            bad(f"unknown case refused: {unknown!r}")

    limits = dict(mc.POLICY_LIMITS)
    problems = mc.validate_limits(limits)
    expect_eq(problems, [], "policy limits are inside the domain bounds")
    # The length-matrix gates observe every produced record; a retention budget
    # below the case's record count would prune them (the sink deletes the
    # oldest file as soon as the budget is exceeded).
    expect_eq(mc.records_produced_by("mirror-archive-tcp"), 10,
              "tcp case produces ten records")
    expect_eq(mc.records_produced_by("mirror-archive-udp"), 12,
              "udp case produces twelve records")
    expect_eq(mc.records_produced_by("mirror-off"), 0, "off case produces none")
    expect(1 <= limits["retention_records"] <= 1_000_000,
           "retention_records is a real bound")
    expect(limits["retention_records"] >= max(
        mc.records_produced_by("mirror-archive-tcp"),
        mc.records_produced_by("mirror-archive-udp")),
        "retention_records can retain one full case matrix")
    expect(8 < mc.records_produced_by("mirror-archive-udp"),
           "the plan's initial 8-record budget cannot retain the UDP matrix")
    for field, value in (
        ("queue_bytes", 65535),
        ("queue_bytes", 8 * 1024 * 1024 + 1),
        ("queue_records", 15),
        ("retention_bytes", 1024 * 1024 - 1),
        ("retention_records", 0),
        ("retention_ms", 999),
        ("connect_timeout_ms", 49),
        ("write_timeout_ms", 60001),
        ("drain_timeout_ms", 0),
    ):
        broken = dict(limits)
        broken[field] = value
        expect(bool(mc.validate_limits(broken)), f"limit {field}={value} rejected")

    for bad_sha in ("", "zz", "0" * 63, "A" * 64):
        try:
            mc.validate_object_sha(bad_sha)
        except ValueError:
            ok(f"object sha refused: {bad_sha!r}")
        else:
            bad(f"object sha refused: {bad_sha!r}")

    try:
        mc.render("mirror-archive-tcp", lab_root=LAB, lab_uid=0, token="NOTHEX",
                  object_sha=OBJECT_SHA, veth="v", subnet="10.213.77")
    except ValueError:
        ok("non-hex token refused")
    else:
        bad("non-hex token refused")


def test_core_shape_matches_team1_renderer() -> None:
    """The duplicated Core snapshot shape must stay key-identical to Team1's.

    guard-team1 is read-only here: only its pure renderer is imported to compare
    the *shape* (keys), never to write anything.
    """
    sys.path.insert(0, str(TEAM1))
    try:
        import case_config  # type: ignore
    except Exception as error:  # pragma: no cover - guard-team1 is expected present
        bad("team1 case_config import", str(error))
        return
    reference = json.loads(
        case_config.render_core_snapshot(
            lab_root=LAB, lab_uid=0, token=TOKEN, object_sha=OBJECT_SHA,
            veth="vm-abcd1234s", subnet="10.213.77", transport="tcp",
        )
    )
    _, core = render("mirror-archive-tcp")
    mine = json.loads(core)

    def shape(value):
        if isinstance(value, dict):
            return {key: shape(item) for key, item in sorted(value.items())}
        if isinstance(value, list):
            return [shape(item) for item in value]
        return type(value).__name__

    expect_eq(shape(mine), shape(reference), "core snapshot shape matches team1")


def main() -> int:
    for name, function in sorted(globals().items()):
        if name.startswith("test_") and callable(function):
            try:
                function()
            except Exception as error:
                bad(name, f"raised {type(error).__name__}: {error}")
    print(f"checks={CHECKS} failures={FAILS}")
    if FAILS:
        print("RESULT: FAIL")
        return 1
    print("RESULT: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
