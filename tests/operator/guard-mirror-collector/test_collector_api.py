#!/usr/bin/env python3
"""Pure tests for the M2 collector Core-HTTP helpers.

RED/GREEN: written before ``collector_api.py``. No loopback request is made:
the HTTP client is driven through an in-memory fake transport, and the token /
redaction / sanitizer proofs reuse the read-only M1 ``mirror_api`` module
unchanged.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import collector_api  # noqa: E402
import mirror_api  # noqa: E402

ACTOR = "actor-uuid"


class FakeTransport:
    def __init__(self, responses: list[tuple[int, dict]]):
        self._responses = list(responses)
        self.calls: list[dict] = []

    def request(self, method, path, *, token=None, body=None, origin=None):
        self.calls.append(
            {"method": method, "path": path, "token": token, "body": body, "origin": origin}
        )
        return self._responses.pop(0)


def test_destination_body_matches_the_actual_dto() -> None:
    body = collector_api.approved_collector_destination_body("lab collector", "lab-collector")
    assert body == {
        "name": "lab collector",
        "kind": {"kind": "approved_collector", "collector_id": "lab-collector"},
        "enabled": True,
    }
    assert collector_api.approved_collector_destination_body(
        "lab collector", "lab-collector", enabled=False
    )["enabled"] is False


def test_policy_body_matches_the_actual_dto() -> None:
    body = collector_api.collector_policy_body(
        name="lab collector metadata",
        service_id="guard-tcp",
        transport="tcp",
        port=21080,
        destination_id="dest-1",
    )
    assert set(body) == {
        "name",
        "enabled",
        "selection",
        "capture_level",
        "redaction",
        "destination_id",
        "limits",
        "expected_revision",
    }
    assert body["enabled"] is False
    assert body["selection"] == {
        "service_ids": ["guard-tcp"],
        "directions": ["client_to_server", "server_to_client"],
        "transport": "tcp",
        "local_ports": [21080],
        "remote_ports": [],
    }
    assert body["capture_level"] == "metadata_only"
    assert body["redaction"] == {"kind": "metadata_only"}
    assert body["limits"] == collector_api.POLICY_LIMITS
    assert body["expected_revision"] == 0


def test_approved_policy_applied_null_then_post_ack_view() -> None:
    transport = FakeTransport(
        [
            (200, {"id": "p1", "enabled": True, "applied_revision": None}),
            (
                200,
                {
                    "desired_revision": 4,
                    "applied_revision": 4,
                    "has_enabled_policy": True,
                    "policies": [
                        {"id": "p1", "desired_revision": 2, "applied_revision": 2}
                    ],
                },
            ),
        ]
    )
    client = mirror_api.MirrorApi(transport, origin="https://localhost:20000")
    created = client.create_policy(
        "fake-token-not-a-secret",
        collector_api.collector_policy_body(
            name="lab",
            service_id="guard-tcp",
            transport="tcp",
            port=21080,
            destination_id="d1",
            enabled=True,
        ),
    )
    assert created["applied_revision"] is None
    status = client.status("fake-token-not-a-secret")
    policy = mirror_api.policy_in_status(status, "p1")
    assert policy is not None
    assert policy["applied_revision"] == policy["desired_revision"]
    assert status["applied_revision"] == status["desired_revision"]


def test_wait_for_applied_and_mirror_ready_are_bounded() -> None:
    class Client:
        def __init__(self, statuses, guard):
            self._statuses = list(statuses)
            self._guard = guard

        def status(self, _token):
            return self._statuses.pop(0) if len(self._statuses) > 1 else self._statuses[0]

        def guard_status(self, _token):
            return self._guard

    clock = [0.0]
    client = Client(
        [
            {"desired_revision": 4, "applied_revision": 3, "has_enabled_policy": True},
            {"desired_revision": 4, "applied_revision": 4, "has_enabled_policy": True},
        ],
        {"connected": True, "mirror_enabled": True, "instance_id": "guard-collector-abcd1234"},
    )
    applied = mirror_api.wait_for_applied(
        client,
        "fake-token-not-a-secret",
        timeout=1.0,
        sleep=lambda seconds: clock.__setitem__(0, clock[0] + seconds),
        clock=lambda: clock[0],
    )
    assert applied["applied"] is True
    ready = mirror_api.wait_for_mirror_ready(
        client,
        "fake-token-not-a-secret",
        expect_enabled=True,
        expect_revision=4,
        expect_instance_id="guard-collector-abcd1234",
        timeout=1.0,
        sleep=lambda seconds: clock.__setitem__(0, clock[0] + seconds),
        clock=lambda: clock[0],
    )
    assert ready["ready"] is True
    assert ready["guard"]["mirror_enabled"] is True


def test_negative_unapproved_reports_the_typed_policy_code() -> None:
    class Client:
        def create_destination(self, _token, body):
            return {"id": "d1", **body}

        def create_policy(self, _token, body):
            raise mirror_api.ApiError(
                "POST /api/v1/mirroring/policies -> HTTP 400 (collector_not_approved)",
                status=400,
                code="collector_not_approved",
            )

    result = collector_api.negative_unapproved(
        Client(),
        "fake-token-not-a-secret",
        collector_id="unapproved-collector",
        service_id="guard-tcp",
        transport="tcp",
        port=21080,
    )
    assert result["destination_status"] == 200
    assert result["destination_id"] == "d1"
    assert result["policy_status"] == 400
    assert result["policy_code"] == "collector_not_approved"


def test_unauthenticated_probe_uses_an_injected_transport() -> None:
    transport = FakeTransport([(401, {"error": {"code": "authentication_failed"}})])
    result = collector_api.probe_unauthenticated_status(
        "http://127.0.0.1:20000", "https://localhost:20000", transport=transport
    )
    assert result["status"] == 401
    assert result["code"] == "authentication_failed"
    assert transport.calls[0]["method"] == "GET"
    assert transport.calls[0]["token"] is None


def test_token_reader_is_strict_and_never_echoes() -> None:
    import tempfile

    with tempfile.TemporaryDirectory(dir="/tmp/opencode") as directory:
        tmp_path = Path(directory)
        token_file = tmp_path / "token.json"
        mirror_api.write_token_file(token_file, "fake-token-not-a-secret")
        assert mirror_api.read_token_file(token_file) == "fake-token-not-a-secret"
        raw = tmp_path / "raw-token"
        raw.write_text("fake-token-not-a-secret", encoding="utf-8")
        raw.chmod(0o600)
        try:
            mirror_api.read_token_file(raw)
        except mirror_api.TokenFileError as error:
            assert "fake-token-not-a-secret" not in str(error)
        else:
            raise AssertionError("a raw token file was accepted")


def test_redaction_removes_secret_shapes() -> None:
    text = (
        "Authorization: Bearer fake-token-not-a-secret\n"
        'access_token = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln"\n'
        "password=hunter2\n"
    )
    cleaned = mirror_api.redact_secrets(text)
    for secret in ("fake-token-not-a-secret", "eyJhbGciOiJIUzI1NiJ9", "hunter2"):
        assert secret not in cleaned


def test_sanitizer_fails_closed() -> None:
    import tempfile

    with tempfile.TemporaryDirectory(dir="/tmp/opencode") as directory:
        tmp_path = Path(directory)
        token_file = tmp_path / "token.json"
        token_file.write_text('{"access_token":"fake-token-not-a-secret"}', encoding="utf-8")
        original = mirror_api._unlink_evidence

        def fail(_path):
            raise OSError("simulated unlink failure")

        mirror_api._unlink_evidence = fail
        try:
            result = mirror_api.sanitize_evidence_tree(tmp_path)
        finally:
            mirror_api._unlink_evidence = original
        assert result["ok"] is False
        assert result["errors"]
        assert all("fake-token-not-a-secret" not in json.dumps(item) for item in result["errors"])


def test_read_audit_strict_normalizes_real_integer() -> None:
    import sqlite3
    import tempfile

    directory = Path(tempfile.mkdtemp(dir="/tmp/opencode"))
    db = directory / "core.sqlite3"
    connection = sqlite3.connect(db)
    connection.execute(
        "CREATE TABLE audit(id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, "
        "actor_kind TEXT NOT NULL, actor_id TEXT NOT NULL, action TEXT NOT NULL, "
        "target TEXT NOT NULL, request_id TEXT NOT NULL, success INTEGER NOT NULL, "
        "metadata TEXT NOT NULL)"
    )
    for value, action in ((1, "mirror.policy.create"), (0, "mirror.policy.delete")):
        connection.execute(
            "INSERT INTO audit(at,actor_kind,actor_id,action,target,request_id,success,metadata) "
            "VALUES(1,'user',?,?,?,?,?, '{}')",
            (ACTOR, action, "t", "r", value),
        )
    connection.commit()
    connection.close()
    audit = collector_api.read_audit_strict(db, ACTOR)
    assert audit["count"] == 2
    assert audit["rows"][0]["success"] is True
    assert audit["rows"][0]["success_raw"] == 1
    assert audit["rows"][1]["success"] is False
    assert audit["rows"][1]["success_raw"] == 0


def test_normalize_audit_success_is_strict() -> None:
    assert collector_api.normalize_audit_success(1) == (True, 1)
    assert collector_api.normalize_audit_success(0) == (False, 0)
    assert collector_api.normalize_audit_success("1") == (None, None)
    assert collector_api.normalize_audit_success(True) == (None, None)
    assert collector_api.normalize_audit_success(None) == (None, None)
    assert collector_api.normalize_audit_success(2) == (None, None)


def main() -> int:
    tests = [(name, fn) for name, fn in sorted(globals().items()) if name.startswith("test_")]
    failures = 0
    for name, fn in tests:
        try:
            fn()
        except Exception as error:  # noqa: BLE001 - test harness
            failures += 1
            print(f"FAIL {name}: {type(error).__name__}: {error}")
        else:
            print(f"ok   {name}")
    print(f"\n{len(tests) - failures}/{len(tests)} passed")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
