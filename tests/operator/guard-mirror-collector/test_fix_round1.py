#!/usr/bin/env python3
"""Fix-round 1 regression suite — written FIRST against the pre-fix harness.

Each test reproduces one review finding against the **current** code. On the
pre-fix harness the relevant tests must FAIL for the documented reason; after the
fix they must PASS. This is the genuine RED→GREEN record for the fix round (the
original round's RED logs were only missing-module failures and are not claimed
as test-first proof).

Covered:
  C1  $LAB_ROOT/run is never created (Guard/Core cannot start)
  C2  core/operations.json is written 0644, not 0600
  C3  guard-identity.json has no instance_id; two gates always FAIL
  C4  audit success is SQLite INTEGER 1, but the gate requires `is True`
  I1  disable-ACK is never gated; a non-disabled/non-ACKed state still PASSes
  I2  literal absence artifacts PASS without a real observation
  I4  `netns_matlse` typo aborts the fail-path finalizer

Pure only: no socket, listener, Guard, Core, netns, BPF, capture or VM. The C1
and I4 tests run bounded `bash -c` subshells over owned temp paths.
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import collector_config  # noqa: E402
import test_collector_frames as golden  # noqa: E402
import verify_collector  # noqa: E402

INSTANCE = golden.GOLDEN_INSTANCE_ID
POLICY_ID = "p1"
ACTOR = "actor-uuid"
LAB = "/root/hydra-mirror-collector-20261205T000000Z-abcd1234"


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


def stream_with_instance(instance_id: str) -> bytes:
    records = []
    observation_id = 1
    for direction in (1, 2):
        for length in verify_collector.TCP_LENGTHS:
            records.append(
                golden.build_record(
                    observation_id=observation_id,
                    direction=direction,
                    transport=1,
                    original_len=length,
                    completeness=2 if length > verify_collector.PREVIEW_BOUND else 1,
                    flags=2 if length > verify_collector.PREVIEW_BOUND else 0,
                    captured_len=0,
                    payload=b"",
                    policy_id=POLICY_ID,
                    service_id="guard-tcp",
                    instance_id=instance_id,
                    local="10.213.77.1:21080",
                    remote="10.213.77.2:40000",
                    redaction=1,
                )
            )
            observation_id += 1
    return golden.build_stream(records)


def base_lab(root: Path) -> None:
    (root / "artifacts").mkdir(parents=True, exist_ok=True)
    (root / "fixture").mkdir(parents=True, exist_ok=True)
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
    write_json(
        root / "artifacts/collector.json",
        {"collector_id": "lab-collector", "expected_uid": 0, "lab_uid": 0,
         "socket_path": f"{LAB}/collector.sock"},
    )


def gate(root: Path, name: str):
    view = verify_collector.Lab(str(root), "collector-on-tcp", "labuser")
    function = verify_collector._GATE_FUNCTIONS[name]
    try:
        return function(view)
    except verify_collector.Missing as error:
        return ("NOT RUN", str(error))
    except verify_collector.Malformed as error:
        return ("FAIL", str(error))


# ---------------------------------------------------------------------------
# C1 — create_roots must create $LAB_ROOT/run (0700).
# ---------------------------------------------------------------------------

def test_c1_create_roots_creates_run_dir(tmp_path: Path) -> None:
    lab = tmp_path / "hydra-mirror-collector-lab"
    evidence = tmp_path / "hydra-mirror-collector-evidence"
    script = f"""
set -u
source {HERE / 'driver.sh'}
collector_lab_root_decision() {{ printf 'ok\\n'; }}
collector_evidence_root_decision() {{ printf 'ok\\n'; }}
LAB_ROOT="$1"
EVIDENCE_ROOT="$2"
create_roots
test -d "$LAB_ROOT/run"
stat -c '%a' "$LAB_ROOT/run"
"""
    result = subprocess.run(
        ["bash", "-c", script, "_", str(lab), str(evidence)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, (
        f"C1: create_roots did not create $LAB_ROOT/run (rc={result.returncode}): "
        f"stdout={result.stdout!r} stderr={result.stderr!r}"
    )
    assert result.stdout.strip().splitlines()[-1] == "700", result.stdout


# ---------------------------------------------------------------------------
# C2 — the rendered --operations file must be 0600.
# ---------------------------------------------------------------------------

def test_c2_operations_file_is_0600(tmp_path: Path) -> None:
    guard_out = tmp_path / "guard.toml"
    core_out = tmp_path / "snapshot.json"
    ops_out = tmp_path / "operations.json"
    result = subprocess.run(
        [
            sys.executable,
            str(HERE / "collector_config.py"),
            "render",
            "--case",
            "collector-on-tcp",
            "--lab-root",
            LAB,
            "--lab-uid",
            "0",
            "--token",
            "abcd1234",
            "--object-sha",
            collector_config.REVIEWED_PINS["object"],
            "--veth",
            "hmc0",
            "--subnet",
            "10.213.77",
            "--collector-path",
            f"{LAB}/collector.sock",
            "--expected-uid",
            "0",
            "--guard-out",
            str(guard_out),
            "--core-out",
            str(core_out),
            "--operations-out",
            str(ops_out),
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr
    mode = stat.S_IMODE(ops_out.stat().st_mode)
    assert mode == 0o600, f"C2: operations.json mode is {oct(mode)}, not 0o600"


# ---------------------------------------------------------------------------
# C3 — real producer shape (no instance_id in guard-identity.json) must PASS.
# ---------------------------------------------------------------------------

def test_c3_producer_identity_without_instance_id(tmp_path: Path) -> None:
    root = tmp_path / "c3"
    base_lab(root)
    # The real M1 guard_identity_snapshot output: process identity only.
    write_json(
        root / "artifacts/guard-identity.json",
        {
            "pid": 1234,
            "start": "100",
            "exe": "/bin/hydra-guard",
            "netns": "net:[1]",
            "alive": True,
        },
    )
    # The observed typed /system/guard view (real API response shape).
    write_json(
        root / "artifacts/status-enabled.json",
        {
            "ready": True,
            "desired_revision": 4,
            "applied_revision": 4,
            "has_enabled_policy": True,
            "guard": {
                "connected": True,
                "installed": True,
                "instance_id": INSTANCE,
                "mirror_enabled": True,
            },
        },
    )
    # The approved capture identity metadata (observed + expected pin).
    write_json(
        root / "artifacts/guard-observed-identity.json",
        {
            "schema": "guard-mirror-collector-observed-identity-v1",
            "source": "system_guard_typed_response",
            "observed_instance_id": INSTANCE,
            "expected_instance_id": INSTANCE,
        },
    )
    write_json(root / "artifacts/policy-create.json", {"id": POLICY_ID, "enabled": True})
    (root / "artifacts/collector-stream.bin").write_bytes(stream_with_instance(INSTANCE))

    applied = gate(root, "collector_apply_acked")
    assert applied[0] == "PASS", f"C3 apply_acked: {applied}"
    records = gate(root, "collector_records_parse")
    assert records[0] == "PASS", f"C3 records_parse: {records}"


def test_c3_wrong_or_missing_instance_id_fails(tmp_path: Path) -> None:
    root = tmp_path / "c3b"
    base_lab(root)
    write_json(
        root / "artifacts/guard-identity.json",
        {"pid": 1234, "start": "100", "exe": "/bin/hydra-guard", "netns": "net:[1]",
         "alive": True},
    )
    write_json(
        root / "artifacts/status-enabled.json",
        {
            "ready": True,
            "desired_revision": 4,
            "applied_revision": 4,
            "has_enabled_policy": True,
            "guard": {"connected": True, "instance_id": "guard-collector-ffffffff",
                      "mirror_enabled": True},
        },
    )
    write_json(
        root / "artifacts/guard-observed-identity.json",
        {
            "observed_instance_id": "guard-collector-ffffffff",
            "expected_instance_id": INSTANCE,
        },
    )
    write_json(root / "artifacts/policy-create.json", {"id": POLICY_ID, "enabled": True})
    (root / "artifacts/collector-stream.bin").write_bytes(stream_with_instance(INSTANCE))
    applied = gate(root, "collector_apply_acked")
    assert applied[0] != "PASS", f"wrong expected pin must not PASS: {applied}"
    # Missing observed identity -> NOT RUN, never PASS.
    (root / "artifacts/guard-observed-identity.json").unlink()
    applied = gate(root, "collector_apply_acked")
    assert applied[0] != "PASS", f"missing observed identity must not PASS: {applied}"


# ---------------------------------------------------------------------------
# C4 — audit success as SQLite INTEGER 1 (real producer) must PASS.
# ---------------------------------------------------------------------------

def test_c4_audit_integer_success(tmp_path: Path) -> None:
    root = tmp_path / "c4"
    base_lab(root)
    rows = [
        {"action": "mirror.destination.create", "actor_kind": "user",
         "actor_id": ACTOR, "success": True, "success_raw": 1},
        {"action": "mirror.policy.create", "actor_kind": "user",
         "actor_id": ACTOR, "success": True, "success_raw": 1},
        {"action": "mirror.policy.enable", "actor_kind": "user",
         "actor_id": ACTOR, "success": True, "success_raw": 1},
        {"action": "mirror.policy.disable", "actor_kind": "user",
         "actor_id": ACTOR, "success": True, "success_raw": 1},
    ]
    write_json(root / "artifacts/audit.json", {"actor_id": ACTOR, "count": 4, "rows": rows})
    result = gate(root, "collector_actor_audited")
    assert result[0] == "PASS", f"C4 audit (int 1): {result}"


def test_c4_audit_string_or_fake_bool_rejected(tmp_path: Path) -> None:
    root = tmp_path / "c4b"
    base_lab(root)
    rows = [
        {"action": "mirror.destination.create", "actor_kind": "user",
         "actor_id": ACTOR, "success": None, "success_raw": None},
    ]
    write_json(root / "artifacts/audit.json", {"actor_id": ACTOR, "count": 1, "rows": rows})
    result = gate(root, "collector_actor_audited")
    assert result[0] != "PASS", f"string '1' must not be accepted: {result}"


def test_c4_real_sqlite_audit_producer(tmp_path: Path) -> None:
    import sqlite3

    import collector_api  # noqa: E402

    db = tmp_path / "core.sqlite3"
    connection = sqlite3.connect(db)
    connection.execute(
        "CREATE TABLE audit(id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, "
        "actor_kind TEXT NOT NULL, actor_id TEXT NOT NULL, action TEXT NOT NULL, "
        "target TEXT NOT NULL, request_id TEXT NOT NULL, success INTEGER NOT NULL, "
        "metadata TEXT NOT NULL)"
    )
    for action in (
        "mirror.destination.create",
        "mirror.policy.create",
        "mirror.policy.enable",
        "mirror.policy.disable",
    ):
        connection.execute(
            "INSERT INTO audit(at,actor_kind,actor_id,action,target,request_id,success,metadata) "
            "VALUES(1,'user',?,'?','t','r',1,'{}')".replace("'?'", "?"),
            (ACTOR, action),
        )
    connection.commit()
    connection.close()
    audit = collector_api.read_audit_strict(db, ACTOR)
    assert audit["rows"] and all(row["success"] is True for row in audit["rows"]), audit
    assert all(row["success_raw"] == 1 for row in audit["rows"]), audit
    root = tmp_path / "c4c"
    base_lab(root)
    write_json(root / "artifacts/audit.json", audit)
    result = gate(root, "collector_actor_audited")
    assert result[0] == "PASS", f"real SQLite producer: {result}"


# ---------------------------------------------------------------------------
# I1 — a non-disabled / non-ACKed disable must not PASS.
# ---------------------------------------------------------------------------

def test_i1_disable_ack_required(tmp_path: Path) -> None:
    root = tmp_path / "i1"
    base_lab(root)
    client, server = [], []
    for length in verify_collector.TCP_LENGTHS:
        digest = sha(f"tcp:{length}")
        client.append({"scope": "in_scope", "event": "exchange", "len": length,
                       "sha256": digest, "transport": "tcp", "ok": True})
        server.append({"scope": "in_scope", "event": "recv", "len": length,
                       "sha256": digest, "transport": "tcp"})
    write_jsonl(root / "fixture/client-disabled.jsonl", client)
    write_jsonl(root / "fixture/server-disabled.jsonl", server)
    # Real fixture v2 stats shape, so this test exercises the disable-ACK gate
    # rather than being rejected earlier by the stats-provenance check.
    write_json(root / "artifacts/collector-stats-before-disable.json",
               {"schema": "guard-mirror-collector-fixture-v2",
                "stats_snapshot_generation": 2, "stats_observed_ns": 2_000_000,
                "process_uid": 0, "frames": 8, "records": 8, "bytes_read": 900})
    write_json(root / "artifacts/collector-stats-after-quiet.json",
               {"schema": "guard-mirror-collector-fixture-v2",
                "stats_snapshot_generation": 3, "stats_observed_ns": 3_000_000,
                "process_uid": 0, "frames": 8, "records": 8, "bytes_read": 900})
    identity = {"pid": 1234, "start": "100", "exe": "/bin/hydra-guard",
                "netns": "net:[1]", "alive": True}
    write_json(root / "artifacts/guard-identity-before.json", identity)
    write_json(root / "artifacts/guard-identity-after.json", identity)
    # A broken disable: still enabled, not ACKed, enabled policy still present.
    write_json(root / "artifacts/toggle-off.json", {"enabled": True})
    write_json(
        root / "artifacts/status-final.json",
        {"desired_revision": 5, "applied_revision": 4, "has_enabled_policy": True},
    )
    result = gate(root, "collector_disable_stops_writes")
    assert result[0] != "PASS", f"I1: non-disabled/non-ACKed disable PASSed: {result}"


# ---------------------------------------------------------------------------
# I2 — a literal absence artifact without a real observation must not PASS.
# ---------------------------------------------------------------------------

def test_i2_literal_absence_not_accepted(tmp_path: Path) -> None:
    root = tmp_path / "i2"
    base_lab(root)
    # The old driver wrote this literal without any lstat/pgrep observation.
    write_json(root / "artifacts/collector-absent.json",
               {"socket_exists": False, "connections": 0})
    result = gate(root, "collector_no_socket_connection")
    assert result[0] != "PASS", f"I2: literal absence PASSed without observation: {result}"


# ---------------------------------------------------------------------------
# I4 — the netns typo must not abort the fail-path finalizer.
# ---------------------------------------------------------------------------

def test_i4_finalize_normalizes_netns_state(tmp_path: Path) -> None:
    lab = tmp_path / "lab"
    evidence = tmp_path / "evidence"
    (lab / "guard").mkdir(parents=True)
    (evidence / "artifacts").mkdir(parents=True)
    (lab / "COLLECTOR-LAB-MARKER").write_text(
        f"lab={lab}\nvalue=hydra-mirror-collector-lab\n", encoding="utf-8"
    )
    script = f"""
set -u
source {HERE / 'collector_lab.sh'}
LAB_ROOT="$1"
EVIDENCE_ROOT="$2"
ARTIFACTS_DIR="$2/artifacts"
REMOVE_LAB=0
KEEP_LAB=1
netns_state_matches_baseline() {{ printf 'changed\\n'; }}
collector_finalize_lab_state keep
cat "$ARTIFACTS_DIR/lab.json"
"""
    result = subprocess.run(
        ["bash", "-c", script, "_", str(lab), str(evidence)],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert "command not found" not in result.stderr, (
        f"I4: the misspelled netns token ran: stderr={result.stderr!r}"
    )
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout.strip())
    assert payload["netns_matches_baseline"] is False, payload


def main() -> int:
    tests = [(name, fn) for name, fn in sorted(globals().items()) if name.startswith("test_")]
    failures = 0
    for name, fn in tests:
        directory = tempfile.mkdtemp(dir="/tmp/opencode")
        try:
            fn(Path(directory))
        except Exception as error:  # noqa: BLE001 - test harness
            failures += 1
            print(f"FAIL {name}: {type(error).__name__}: {error}")
        else:
            print(f"ok   {name}")
    print(f"\n{len(tests) - failures}/{len(tests)} passed")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())