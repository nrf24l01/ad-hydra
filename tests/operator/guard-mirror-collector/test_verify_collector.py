#!/usr/bin/env python3
"""Pure tests for the M2 gate evaluator and acceptance contract.

Builds a fake evidence tree for each case, evaluates every gate, then corrupts
one artifact at a time to prove FAIL/NOT RUN. No lab, socket, Guard, Core or VM
is touched.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import collector_acceptance  # noqa: E402
import collector_config  # noqa: E402
import collector_frames  # noqa: E402
import test_collector_frames as golden  # noqa: E402
import verify_collector  # noqa: E402

LAB = "/root/hydra-mirror-collector-20261205T000000Z-abcd1234"
SOCKET = f"{LAB}/run/collector/collector.sock"
TOKEN = "abcd1234"
INSTANCE = f"guard-collector-{TOKEN}"
POLICY_ID = "p1"
ACTOR = "actor-uuid"



def stats_payload(generation: int = 1, observed_ns: int = 1_000_000, **fields):
    """The real fixture stats shape: v2 schema + monotonic generation + clock."""
    payload = {
        "schema": "guard-mirror-collector-fixture-v2",
        "stats_snapshot_generation": generation,
        "stats_observed_ns": observed_ns,
        "process_uid": 0,
    }
    payload.update(fields)
    return payload


def write_json(path: Path, payload) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def write_jsonl(path: Path, rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        "".join(json.dumps(row, sort_keys=True) + "\n" for row in rows), encoding="utf-8"
    )


def sha(text: str) -> str:
    import hashlib

    return hashlib.sha256(text.encode()).hexdigest()


def fixture_rows(transport: str, lengths: tuple[int, ...], *, binary: bool = False):
    client = []
    server = []
    for length in lengths:
        if binary and length == 200:
            digest = verify_collector._expected_binary_sha()
        else:
            digest = sha(f"{transport}:{length}:{'binary' if binary and length == 200 else 'ascii'}")
        client.append(
            {
                "scope": "in_scope",
                "event": "exchange",
                "len": length,
                "sha256": digest,
                "transport": transport,
                "ok": True,
                **({"binary": True} if binary and length == 200 else {}),
            }
        )
        server.append(
            {
                "scope": "in_scope",
                "event": "recv",
                "len": length,
                "sha256": digest,
                "transport": transport,
            }
        )
    return client, server


def record_bytes(
    *, length: int, direction: int, observation_id: int, transport: str, truncated: bool
) -> bytes:
    return golden.build_record(
        observation_id=observation_id,
        direction=direction,
        transport=2 if transport == "udp" else 1,
        original_len=length,
        completeness=2 if truncated else 1,
        flags=2 if truncated else 0,
        captured_len=0,
        payload=b"",
        policy_id=POLICY_ID,
        service_id="guard-udp" if transport == "udp" else "guard-tcp",
        instance_id=INSTANCE,
        local=f"10.213.77.1:{21090 if transport == 'udp' else 21080}",
        remote="10.213.77.2:40000",
        redaction=1,
    )


def build_stream(case: str) -> tuple[bytes, int]:
    lengths = verify_collector.LENGTHS[verify_collector.SERVICE[case][2]]
    records = []
    observation_id = 1
    for direction in (1, 2):
        for length in lengths:
            records.append(
                record_bytes(
                    length=length,
                    direction=direction,
                    observation_id=observation_id,
                    transport=verify_collector.SERVICE[case][2],
                    truncated=length > verify_collector.PREVIEW_BOUND,
                )
            )
            observation_id += 1
    return golden.build_stream(records), len(records)


def base_common(root: Path, case: str) -> None:
    write_json(
        root / "artifacts/host-compare.json",
        {item: True for item in verify_collector.HOST_ITEMS},
    )
    write_json(
        root / "artifacts/lab.json",
        {
            "removed": True,
            "marker_removed": True,
            "pgrep_empty": True,
            "netns_matches_baseline": True,
        },
    )
    write_json(root / "artifacts/actor.json", {"kind": "user", "id": ACTOR})


def build_config_artifacts(root: Path, case: str) -> None:
    rendered = collector_config.render(
        case,
        lab_root=LAB,
        lab_uid=0,
        token=TOKEN,
        object_sha=collector_config.REVIEWED_PINS["object"],
        veth="hmc0",
        subnet="10.213.77",
        collector_path=SOCKET,
        expected_uid=0,
        collector_id="lab-collector",
    )
    gates, details = collector_config.check(
        case,
        guard_text=rendered["guard"],
        core_text=rendered["core"],
        operations_text=rendered["operations"],
        collector_path=SOCKET,
        expected_uid=0,
    )
    write_json(root / "artifacts/guard-config-check.json",
               {"ok": all(gates.values()), "gates": gates, "details": details})
    (root / "artifacts/guard-check.rc").write_text("0\n", encoding="utf-8")
    if rendered["operations"] is None:
        write_json(root / "artifacts/operations-check.json", {"present": False})
    else:
        op_gates, op_details = collector_config.check_operations(
            rendered["operations"], collector_path=SOCKET, expected_uid=0
        )
        write_json(
            root / "artifacts/operations-check.json",
            {"present": True, "ok": all(op_gates.values()), "gates": op_gates,
             "details": op_details},
        )


def build_off(root: Path) -> None:
    base_common(root, "collector-off")
    build_config_artifacts(root, "collector-off")
    write_json(
        root / "artifacts/guard-status-off.json",
        {"connected": True, "mirror_enabled": False},
    )
    write_json(
        root / "artifacts/status-baseline.json",
        {"desired_revision": 0, "applied_revision": 0, "has_enabled_policy": False,
         "policies": [], "destinations": []},
    )
    write_json(
        root / "artifacts/collector-socket-observe.json",
        {"schema": "guard-mirror-collector-socket-observe-v1", "source": "lstat+pgrep",
         "socket_exists": False, "socket_is_symlink": False,
         "collector_pid_alive": False, "collector_live_refs": 0,
         "collector_live_refs_error": None, "collector_live_refs_pids": [],
         "lab_process_count": 3, "parent_mode": "700"},
    )
    tcp_client, tcp_server = fixture_rows("tcp", verify_collector.TCP_LENGTHS)
    udp_client, udp_server = fixture_rows("udp", verify_collector.UDP_LENGTHS)
    write_jsonl(root / "fixture/client-off-tcp.jsonl", tcp_client)
    write_jsonl(root / "fixture/client-off-udp.jsonl", udp_client)
    write_jsonl(root / "fixture/server-off.jsonl", tcp_server + udp_server)


def build_on(root: Path, case: str) -> None:
    base_common(root, case)
    build_config_artifacts(root, case)
    transport = verify_collector.SERVICE[case][2]
    lengths = verify_collector.LENGTHS[transport]
    write_json(
        root / "artifacts/collector.json",
        {"collector_id": "lab-collector", "expected_uid": 0, "lab_uid": 0,
         "socket_path": SOCKET},
    )
    write_json(
        root / "artifacts/guard-identity.json",
        {"pid": 1234, "start": "100", "exe": "/bin/hydra-guard",
         "netns": "net:[1]", "alive": True},
    )
    write_json(
        root / "artifacts/guard-observed-identity.json",
        {"schema": "guard-mirror-collector-observed-identity-v1",
         "source": "system_guard_typed_response",
         "observed_instance_id": INSTANCE, "expected_instance_id": INSTANCE},
    )
    write_json(
        root / "artifacts/destination.json",
        {"id": "d1", "kind": "approved_collector", "target_id": "lab-collector",
         "enabled": True},
    )
    write_json(
        root / "artifacts/policy-create.json",
        {"id": POLICY_ID, "enabled": False, "applied_revision": None},
    )
    write_json(
        root / "artifacts/status-disabled.json",
        {"desired_revision": 4, "applied_revision": 4, "has_enabled_policy": False,
         "policies": [{"id": POLICY_ID, "desired_revision": 2, "applied_revision": 2,
                       "destination_id": "d1"}],
         "destinations": [{"id": "d1", "kind": "approved_collector"}]},
    )
    write_json(
        root / "artifacts/collector-before-enable.json",
        stats_payload(1, 1_000_000, connections=0, accepted=0, handshakes=0, frames=0,
                      records=0, bytes_to_peer=0, socket_owner_uid=0,
                      expected_peer_uid=0, errors=[]),
    )
    off_client, off_server = fixture_rows(transport, lengths)
    write_jsonl(root / "fixture/client-off-policy.jsonl", off_client)
    write_jsonl(root / "fixture/server-off-policy.jsonl", off_server)
    write_json(root / "artifacts/toggle-on.json", {"enabled": True})
    write_json(
        root / "artifacts/status-enabled.json",
        {"ready": True, "desired_revision": 4, "applied_revision": 4,
         "has_enabled_policy": True,
         "guard": {"connected": True, "mirror_enabled": True, "instance_id": INSTANCE}},
    )
    on_client, on_server = fixture_rows(transport, lengths, binary=(transport == "tcp"))
    write_jsonl(root / "fixture/client-on.jsonl", on_client)
    # The server log carries the in-scope rows plus the out-of-scope datagram.
    on_server = on_server + [
        {"scope": "out_of_scope", "event": "recv", "len": 4, "sha256": sha("out"),
         "transport": "udp"}
    ]
    write_jsonl(root / "fixture/server-on.jsonl", on_server)
    write_jsonl(
        root / "fixture/client-out.jsonl",
        [{"scope": "out_of_scope", "event": "exchange", "len": 4, "sha256": sha("out"),
          "transport": "udp", "ok": True}],
    )
    stream, count = build_stream(case)
    (root / "artifacts/collector-stream.bin").write_bytes(stream)
    write_json(
        root / "artifacts/collector-stats.json",
        stats_payload(2, 2_000_000, collector_id="lab-collector", handshake_version=1,
                      handshake_reserved=0, connections=1, accepted=1,
                      peer_uid_rejections=0, handshakes=1, frames=count, records=count,
                      bytes_to_peer=0, sentinel_written=False, socket_owner_uid=0,
                      socket_mode=0o600, parent_mode=0o700, expected_peer_uid=0,
                      listen_uid=0, errors=[]),
    )
    for name in ("unavailable", "slow", "sentinel", "disabled"):
        client, server = fixture_rows(transport, lengths)
        write_jsonl(root / f"fixture/client-{name}.jsonl", client)
        write_jsonl(root / f"fixture/server-{name}.jsonl", server)
    write_json(
        root / "artifacts/collector-unavailable.json",
        {"schema": "guard-mirror-collector-socket-observe-v1", "source": "lstat+pgrep",
         "socket_exists": False, "socket_is_symlink": False,
         "collector_pid_alive": False, "collector_live_refs": 0,
         "collector_live_refs_error": None, "collector_live_refs_pids": []},
    )
    write_json(
        root / "artifacts/collector-slow-stats.json",
        stats_payload(1, 1_000_000, accepted=1, read_delay_ms=250, bytes_to_peer=0,
                      errors=[]),
    )
    sentinel = b"NOT-A-SERVICE-ANSWER"
    import hashlib

    write_json(
        root / "artifacts/collector-sentinel-stats.json",
        stats_payload(1, 1_000_000, accepted=1, sentinel_written=True,
                      bytes_to_peer=len(sentinel),
                      sentinel_sha256=hashlib.sha256(sentinel).hexdigest(), errors=[]),
    )
    write_json(
        root / "artifacts/collector-stats-before-disable.json",
        stats_payload(2, 2_000_000, frames=count, records=count, bytes_read=1000),
    )
    write_json(
        root / "artifacts/collector-stats-after-quiet.json",
        stats_payload(3, 3_000_000, frames=count, records=count, bytes_read=1000),
    )
    identity = {"instance_id": INSTANCE, "pid": 1234, "start": "100",
                "exe": "/bin/hydra-guard", "netns": "net:[1]", "alive": True}
    write_json(root / "artifacts/guard-identity-before.json", identity)
    write_json(root / "artifacts/guard-identity-after.json", identity)
    write_json(root / "artifacts/toggle-off.json", {"enabled": False})
    write_json(
        root / "artifacts/status-final.json",
        {"desired_revision": 5, "applied_revision": 5, "has_enabled_policy": False},
    )
    rows = [
        {"action": "mirror.destination.create", "actor_kind": "user", "actor_id": ACTOR,
         "success": True, "success_raw": 1},
        {"action": "mirror.policy.create", "actor_kind": "user", "actor_id": ACTOR,
         "success": True, "success_raw": 1},
        {"action": "mirror.policy.enable", "actor_kind": "user", "actor_id": ACTOR,
         "success": True, "success_raw": 1},
        {"action": "mirror.policy.disable", "actor_kind": "user", "actor_id": ACTOR,
         "success": True, "success_raw": 1},
    ]
    write_json(root / "artifacts/audit.json", {"actor_id": ACTOR, "count": len(rows),
                                               "rows": rows})


def build_mismatch(root: Path) -> None:
    case = "collector-peer-uid-mismatch"
    base_common(root, case)
    build_config_artifacts(root, case)
    transport = "tcp"
    lengths = verify_collector.TCP_LENGTHS
    write_json(
        root / "artifacts/collector.json",
        {"collector_id": "lab-collector", "expected_uid": 0, "lab_uid": 0,
         "socket_path": SOCKET},
    )
    write_json(
        root / "artifacts/guard-identity.json",
        {"pid": 1234, "start": "100", "exe": "/bin/hydra-guard",
         "netns": "net:[1]", "alive": True},
    )
    write_json(
        root / "artifacts/guard-observed-identity.json",
        {"schema": "guard-mirror-collector-observed-identity-v1",
         "source": "system_guard_typed_response",
         "observed_instance_id": INSTANCE, "expected_instance_id": INSTANCE},
    )
    write_json(
        root / "artifacts/destination.json",
        {"id": "d1", "kind": "approved_collector", "target_id": "lab-collector",
         "enabled": True},
    )
    write_json(
        root / "artifacts/policy-create.json",
        {"id": POLICY_ID, "enabled": False, "applied_revision": None},
    )
    write_json(
        root / "artifacts/status-disabled.json",
        {"desired_revision": 4, "applied_revision": 4, "has_enabled_policy": False,
         "policies": [{"id": POLICY_ID, "desired_revision": 2, "applied_revision": 2,
                       "destination_id": "d1"}],
         "destinations": [{"id": "d1", "kind": "approved_collector"}]},
    )
    write_json(
        root / "artifacts/collector-before-enable.json",
        stats_payload(1, 1_000_000, connections=0, accepted=0, handshakes=0, frames=0,
                      records=0, bytes_to_peer=0, socket_owner_uid=0,
                      expected_peer_uid=0, errors=[]),
    )
    write_json(root / "artifacts/toggle-on.json", {"enabled": True})
    write_json(
        root / "artifacts/status-enabled.json",
        {"ready": True, "desired_revision": 4, "applied_revision": 4,
         "has_enabled_policy": True,
         "guard": {"connected": True, "mirror_enabled": True, "instance_id": INSTANCE}},
    )
    write_json(
        root / "artifacts/collector-mismatch-owner-stats.json",
        stats_payload(1, 1_000_000, socket_owner_uid=1000, expected_peer_uid=0,
                      connections=0, handshakes=0, frames=0, records=0,
                      bytes_to_peer=0, errors=[]),
    )
    write_json(
        root / "artifacts/collector-mismatch-peercred-stats.json",
        stats_payload(1, 1_000_000, socket_owner_uid=0, listen_uid=60981,
                      process_uid=60981, expected_peer_uid=0, connections=1,
                      accepted=1, peer_uid_rejections=0, handshakes=0, frames=0,
                      records=0, bytes_to_peer=0, errors=[]),
    )
    client, server = fixture_rows(transport, lengths)
    write_jsonl(root / "fixture/client-mismatch.jsonl", client)
    write_jsonl(root / "fixture/server-mismatch.jsonl", server)
    peercred_client, peercred_server = fixture_rows(transport, lengths)
    write_jsonl(root / "fixture/client-mismatch-peercred.jsonl", peercred_client)
    write_jsonl(root / "fixture/server-mismatch-peercred.jsonl", peercred_server)
    rows = [
        {"action": "mirror.destination.create", "actor_kind": "user", "actor_id": ACTOR,
         "success": True, "success_raw": 1},
        {"action": "mirror.policy.create", "actor_kind": "user", "actor_id": ACTOR,
         "success": True, "success_raw": 1},
        {"action": "mirror.policy.enable", "actor_kind": "user", "actor_id": ACTOR,
         "success": True, "success_raw": 1},
        {"action": "mirror.policy.disable", "actor_kind": "user", "actor_id": ACTOR,
         "success": True, "success_raw": 1},
    ]
    write_json(root / "artifacts/audit.json", {"actor_id": ACTOR, "count": len(rows),
                                               "rows": rows})


def build_negatives(root: Path) -> None:
    case = "collector-negatives"
    base_common(root, case)
    build_config_artifacts(root, case)
    write_json(
        root / "artifacts/collector.json",
        {"collector_id": "lab-collector", "expected_uid": 0, "lab_uid": 0,
         "socket_path": SOCKET},
    )
    write_json(
        root / "artifacts/negative-unauthenticated.json",
        {"status": 401, "code": "authentication_failed"},
    )
    write_json(
        root / "artifacts/negative-approved.json",
        {"destination": {"id": "d-approved", "kind": "approved_collector",
                         "target_id": "lab-collector"},
         "policy": {"id": "p-approved", "enabled": False}},
    )
    write_json(
        root / "artifacts/negative-unapproved.json",
        {"destination_status": 200, "destination_id": "d-unapproved",
         "policy_status": 400, "policy_code": "collector_not_approved"},
    )
    write_json(
        root / "artifacts/negative-status.json",
        {"policies": [{"id": "p-approved", "destination_id": "d-approved"}]},
    )
    rows = [
        {"action": "mirror.destination.create", "actor_kind": "user", "actor_id": ACTOR,
         "success": True, "success_raw": 1},
        {"action": "mirror.policy.create", "actor_kind": "user", "actor_id": ACTOR,
         "success": True, "success_raw": 1},
    ]
    write_json(root / "artifacts/audit.json", {"actor_id": ACTOR, "count": len(rows),
                                               "rows": rows})


BUILDERS = {
    "collector-off": build_off,
    "collector-on-tcp": lambda root: build_on(root, "collector-on-tcp"),
    "collector-on-udp": lambda root: build_on(root, "collector-on-udp"),
    "collector-peer-uid-mismatch": build_mismatch,
    "collector-negatives": build_negatives,
}


def evaluate(root: Path, case: str):
    return verify_collector.evaluate(case=case, lab=str(root), user="labuser")


def test_all_five_cases_are_green(tmp_path: Path) -> None:
    for case, builder in BUILDERS.items():
        root = tmp_path / case
        root.mkdir()
        builder(root)
        gates = evaluate(root, case)
        failures = {name: value for name, value in gates.items() if value[1] != "PASS"}
        assert not failures, f"{case}: {failures}"
        assert len(gates) == len(verify_collector.expected_gates(case))


def test_missing_artifact_is_not_run(tmp_path: Path) -> None:
    root = tmp_path / "collector-on-tcp"
    root.mkdir()
    build_on(root, "collector-on-tcp")
    (root / "artifacts/collector-stream.bin").unlink()
    gates = evaluate(root, "collector-on-tcp")
    assert gates["collector_handshake"][1] == "NOT RUN"
    assert gates["collector_records_parse"][1] == "NOT RUN"


def test_malformed_stream_is_fail(tmp_path: Path) -> None:
    root = tmp_path / "collector-on-tcp"
    root.mkdir()
    build_on(root, "collector-on-tcp")
    (root / "artifacts/collector-stream.bin").write_bytes(b"HYMCOL1\x00\x00\x02\x00\x00\x00\x0d")
    gates = evaluate(root, "collector-on-tcp")
    assert gates["collector_handshake"][1] == "FAIL"
    assert "handshake" in gates["collector_handshake"][2]


def test_wrong_metadata_is_fail(tmp_path: Path) -> None:
    root = tmp_path / "collector-on-tcp"
    root.mkdir()
    build_on(root, "collector-on-tcp")
    stats = json.loads((root / "artifacts/collector-stats.json").read_text())
    stats["bytes_to_peer"] = 4
    write_json(root / "artifacts/collector-stats.json", stats)
    gates = evaluate(root, "collector-on-tcp")
    assert gates["collector_never_responds"][1] == "FAIL"


def test_acceptance_requires_all_five(tmp_path: Path) -> None:
    statuses = []
    for case, builder in BUILDERS.items():
        root = tmp_path / case
        root.mkdir()
        builder(root)
        status = root / "status.tsv"
        gates = evaluate(root, case)
        status.write_text("phase\tgate\tresult\treason\n", encoding="utf-8")
        verify_collector._append_status(status, gates)
        statuses.append(str(status))
    gates, detail = collector_acceptance.acceptance(statuses)
    assert all(gates.values()), (gates, detail)
    assert collector_acceptance.exit_code(gates) == 0
    # Missing one report -> unproven, exit 3.
    gates, detail = collector_acceptance.acceptance(statuses[:-1])
    assert gates["all_five_reports_present"] is False
    assert collector_acceptance.exit_code(gates) == 3


def test_acceptance_rejects_duplicate_and_misphased(tmp_path: Path) -> None:
    root = tmp_path / "collector-off"
    root.mkdir()
    build_off(root)
    gates = evaluate(root, "collector-off")
    status = root / "status.tsv"
    status.write_text("phase\tgate\tresult\treason\n", encoding="utf-8")
    verify_collector._append_status(status, gates)
    text = status.read_text(encoding="utf-8")
    # Duplicate a gate.
    duplicate = status.parent / "duplicate.tsv"
    duplicate.write_text(text + "collector-off\tcollector_no_engine\tPASS\tdup\n", encoding="utf-8")
    gates, detail = collector_acceptance.acceptance([str(duplicate)])
    assert gates["no_duplicate_gate"] is False
    # Mis-phase a gate.
    misphased = status.parent / "misphased.tsv"
    misphased.write_text(
        text.replace("collector-off\tcollector_no_engine\tPASS",
                     "postflight\tcollector_no_engine\tPASS"),
        encoding="utf-8",
    )
    gates, detail = collector_acceptance.acceptance([str(misphased)])
    assert gates["no_misphased_gate"] is False


def test_acceptance_self_check() -> None:
    assert collector_acceptance.self_check() == 0


def main() -> int:
    import inspect

    tests = [(name, fn) for name, fn in sorted(globals().items()) if name.startswith("test_")]
    failures = 0
    for name, fn in tests:
        kwargs = {}
        if "tmp_path" in inspect.signature(fn).parameters:
            directory = tempfile.mkdtemp(dir="/tmp/opencode")
            kwargs["tmp_path"] = Path(directory)
        try:
            fn(**kwargs)
        except Exception as error:  # noqa: BLE001 - test harness
            failures += 1
            print(f"FAIL {name}: {type(error).__name__}: {error}")
        else:
            print(f"ok   {name}")
    print(f"\n{len(tests) - failures}/{len(tests)} passed")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())