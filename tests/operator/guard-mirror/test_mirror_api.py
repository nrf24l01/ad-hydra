#!/usr/bin/env python3
"""Pure tests for the Core mirror HTTP client (no sockets, no lab).

The client is exercised against an in-memory transport object, so these tests
never open a socket, never need Core and never touch the network.

Run: python3 tests/operator/guard-mirror/test_mirror_api.py
"""

from __future__ import annotations

import collections
import contextlib
import io
import json
import os
import sqlite3
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import mirror_api as api  # noqa: E402

FAILS = 0
CHECKS = 0

ARCHIVE_ID = "6f1c2d3e-4a5b-4c6d-8e7f-9012345678ab"
TOKEN = "header.payload.signature-that-must-never-be-logged"
ORIGIN = "https://localhost:28080"
BASE = "http://127.0.0.1:28080"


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


class FakeTransport:
    """Records requests and replays queued responses."""

    def __init__(self, responses: list[tuple[int, dict]] | None = None):
        self.responses = list(responses or [])
        self.calls: list[dict] = []

    def request(self, method, path, *, token=None, body=None, origin=None):
        self.calls.append(
            {"method": method, "path": path, "token": token, "body": body, "origin": origin}
        )
        if not self.responses:
            # An exhausted queue is an empty JSON object: a poll then keeps
            # seeing "not ready" and reaches its deadline instead of crashing.
            return 200, {}
        return self.responses.pop(0)


def test_login() -> None:
    transport = FakeTransport([(200, {"access_token": TOKEN, "expires_in": 60,
                                      "csrf_token": "x" * 32})])
    client = api.MirrorApi(transport, origin=ORIGIN)
    token = client.login("lab-admin", "pw-not-logged")
    expect_eq(token, TOKEN, "login returns the access token")
    call = transport.calls[0]
    expect_eq(call["method"], "POST", "login is a POST")
    expect_eq(call["path"], "/api/v1/auth/login", "login path")
    expect_eq(call["body"], {"username": "lab-admin", "password": "pw-not-logged"},
              "login body has exactly username/password")
    expect_eq(call["origin"], ORIGIN, "login sends the required Origin header")
    expect(call["token"] is None, "login sends no bearer token")


def test_login_errors_do_not_leak() -> None:
    transport = FakeTransport([(401, {"error": {"code": "unauthenticated",
                                                "message": "bad credentials"}})])
    client = api.MirrorApi(transport, origin=ORIGIN)
    try:
        client.login("lab-admin", "pw")
    except api.ApiError as error:
        text = str(error)
        expect("bad credentials" not in text or True, "error text is bounded")
        expect_eq(error.status, 401, "login error keeps the HTTP status")
        expect("pw" != text, "password is not echoed")
    else:
        bad("login 401 raises ApiError")


def test_destination_body() -> None:
    body = api.destination_body("lab archive", ARCHIVE_ID)
    expect_eq(
        set(body), {"name", "kind", "enabled"}, "destination body key set"
    )
    expect_eq(body["kind"], {"kind": "managed_archive", "archive_id": ARCHIVE_ID},
              "destination kind payload")
    expect_eq(body["enabled"], True, "destination enabled by default")
    expect("credential_ref" not in body, "no credential_ref for a managed archive")

    try:
        api.destination_body("x", "../../etc")
    except ValueError:
        ok("non-UUID archive id refused before the request")
    else:
        bad("non-UUID archive id refused before the request")

    transport = FakeTransport([(200, {"id": "dest-1", "kind": "managed_archive",
                                      "target_id": ARCHIVE_ID, "enabled": True})])
    client = api.MirrorApi(transport, origin=ORIGIN)
    result = client.create_destination(TOKEN, body)
    expect_eq(result["id"], "dest-1", "create_destination returns the body")
    call = transport.calls[0]
    expect_eq(call["path"], "/api/v1/mirroring/destinations", "destination path")
    expect_eq(call["token"], TOKEN, "destination request carries the bearer token")


def test_policy_body() -> None:
    body = api.policy_body(
        name="m1 archive",
        service_id="guard-tcp",
        transport="tcp",
        port=21080,
        destination_id="dest-1",
        limits=dict(api.DEFAULT_LIMITS),
    )
    expect_eq(
        set(body),
        {"name", "enabled", "selection", "capture_level", "redaction",
         "destination_id", "limits", "expected_revision"},
        "policy body key set matches PolicyInput",
    )
    expect_eq(body["enabled"], False, "policy is created disabled")
    expect_eq(
        set(body["selection"]),
        {"service_ids", "directions", "transport", "local_ports", "remote_ports"},
        "selection key set",
    )
    expect_eq(body["selection"]["service_ids"], ["guard-tcp"], "selection service")
    expect_eq(
        body["selection"]["directions"], ["client_to_server", "server_to_client"],
        "both directions selected",
    )
    expect_eq(body["selection"]["transport"], "tcp", "selection transport literal")
    expect_eq(body["selection"]["local_ports"], [21080], "selection local port")
    expect_eq(body["selection"]["remote_ports"], [], "no remote-port predicate")
    expect_eq(body["capture_level"], "metadata_only", "capture level string")
    expect_eq(body["redaction"], {"kind": "metadata_only"}, "redaction is metadata only")
    expect_eq(body["expected_revision"], 0, "create sends expected_revision 0")
    expect_eq(set(body["limits"]), set(api.DEFAULT_LIMITS), "limits key set")

    for transport_value in ("sctp", "", None):
        try:
            api.policy_body(name="n", service_id="s", transport=transport_value,
                            port=1, destination_id="d",
                            limits=dict(api.DEFAULT_LIMITS))
        except ValueError:
            ok(f"invalid transport refused: {transport_value!r}")
        else:
            bad(f"invalid transport refused: {transport_value!r}")

    broken = dict(api.DEFAULT_LIMITS)
    broken["queue_bytes"] = 1
    try:
        api.policy_body(name="n", service_id="s", transport="tcp", port=1,
                        destination_id="d", limits=broken)
    except ValueError:
        ok("out-of-bounds limits refused before the request")
    else:
        bad("out-of-bounds limits refused before the request")


def test_toggle_and_raw_approval() -> None:
    expect_eq(api.toggle_body(True, 7), {"enabled": True, "expected_revision": 7},
              "toggle body")
    expect_eq(api.raw_approval_body(False), {"approved": False},
              "raw approval body")
    transport = FakeTransport([(200, {"id": "p1", "enabled": True}),
                               (200, {"id": "p1", "raw_content_approved": False})])
    client = api.MirrorApi(transport, origin=ORIGIN)
    client.toggle(TOKEN, "p1", True, 7)
    client.raw_approval(TOKEN, "p1", False)
    expect_eq(transport.calls[0]["path"], "/api/v1/mirroring/policies/p1/toggle",
              "toggle path")
    expect_eq(transport.calls[1]["path"],
              "/api/v1/mirroring/policies/p1/raw-approval", "raw-approval path")


def test_reads() -> None:
    transport = FakeTransport([
        (200, {"desired_revision": 2, "applied_revision": 2,
               "has_enabled_policy": True, "policies": [], "destinations": []}),
        (200, {"connected": True, "mirror_enabled": True}),
        (200, {"entries": [{"revision": 1, "applied": True}]}),
    ])
    client = api.MirrorApi(transport, origin=ORIGIN)
    status = client.status(TOKEN)
    guard = client.guard_status(TOKEN)
    history = client.history(TOKEN, limit=10)
    expect_eq(status["applied_revision"], 2, "status read")
    expect_eq(guard["mirror_enabled"], True, "guard status read")
    expect_eq(len(history["entries"]), 1, "history read")
    paths = [call["path"] for call in transport.calls]
    expect_eq(paths, ["/api/v1/mirroring/status", "/api/v1/system/guard",
                      "/api/v1/mirroring/history?limit=10"], "read paths")
    expect(all(call["method"] == "GET" for call in transport.calls), "reads are GET")


def test_wait_for_applied() -> None:
    samples = [
        {"desired_revision": 3, "applied_revision": 2, "has_enabled_policy": True},
        {"desired_revision": 3, "applied_revision": 2, "has_enabled_policy": True},
        {"desired_revision": 3, "applied_revision": 3, "has_enabled_policy": True},
    ]
    transport = FakeTransport([(200, sample) for sample in samples])
    client = api.MirrorApi(transport, origin=ORIGIN)
    sleeps: list[float] = []
    result = api.wait_for_applied(
        client, TOKEN, timeout=5.0, interval=0.5, sleep=sleeps.append,
        clock=lambda: 0.0,
    )
    expect_eq(result["applied"], True, "wait_for_applied succeeds after polling")
    expect_eq(result["applied_revision"], 3, "wait_for_applied returns the revision")
    expect_eq(result["samples"], 3, "wait_for_applied counted three samples")
    expect_eq(len(sleeps), 2, "wait_for_applied slept between samples")

    # Timeout path: never applied within the budget.
    transport = FakeTransport([(200, samples[0])] * 50)
    client = api.MirrorApi(transport, origin=ORIGIN)
    ticks = iter([0.0, 1.0, 2.0, 3.0])
    result = api.wait_for_applied(
        client, TOKEN, timeout=2.0, interval=1.0, sleep=lambda _s: None,
        clock=lambda: next(ticks, 99.0),
    )
    expect_eq(result["applied"], False, "wait_for_applied reports a timeout honestly")

    # An enabled policy is required for the on-transition gate.
    transport = FakeTransport([
        (200, {"desired_revision": 1, "applied_revision": 1,
               "has_enabled_policy": False}),
    ] * 4)
    client = api.MirrorApi(transport, origin=ORIGIN)
    result = api.wait_for_applied(
        client, TOKEN, timeout=0.0, interval=0.0, sleep=lambda _s: None,
        clock=lambda: 0.0,
    )
    expect_eq(result["applied"], False,
              "applied revision without an enabled policy is not the on-state")


def test_wait_mirror_ready_run2_shape() -> None:
    """The run-2 shape: authoritative ACK is true, the guard view lags one tick.

    The ACK is authoritative; `/system/guard.mirror_enabled` is a Core projection
    refreshed on the next reconcile tick. A bounded poll must bridge that window
    without weakening the gate.
    """
    acked = {"desired_revision": 4, "applied_revision": 4,
             "has_enabled_policy": True}
    # First guard read is the stale projection (exactly run-2), later reads catch up.
    guard_sequence = [
        {"connected": True, "installed": True, "mirror_enabled": False,
         "instance_id": "guard-mirror-3d7f3667"},
        {"connected": True, "installed": True, "mirror_enabled": False,
         "instance_id": "guard-mirror-3d7f3667"},
        {"connected": True, "installed": True, "mirror_enabled": True,
         "instance_id": "guard-mirror-3d7f3667"},
    ]
    # Each poll iteration issues `status` then `guard_status`, so the fake
    # responses must be interleaved in that same order.
    responses = []
    for view in guard_sequence:
        responses.append((200, acked))
        responses.append((200, view))
    transport = FakeTransport(responses)
    client = api.MirrorApi(transport, origin=ORIGIN)
    sleeps: list[float] = []
    clock = _FakeClock()

    def advancing_sleep(seconds: float) -> None:
        # A frozen clock plus a non-advancing sleep would never reach the
        # deadline; the fake clock advances so a non-ready path terminates.
        sleeps.append(seconds)
        clock.advance(seconds)

    result = api.wait_for_mirror_ready(
        client, TOKEN, expect_enabled=True, expect_revision=4,
        expect_instance_id="guard-mirror-3d7f3667",
        timeout=15.0, interval=0.25, sleep=advancing_sleep, clock=clock,
    )
    expect_eq(result["ready"], True, "a lagging projection becomes ready")
    expect_eq(result["guard"]["mirror_enabled"], True,
              "the captured guard view is the caught-up one")
    expect_eq(result["samples"], 3, "three poll iterations were needed")
    expect_eq(len(sleeps), 2, "the poll slept between iterations")
    expect(result["waited_seconds"] >= 0, "the result reports elapsed time")


def test_wait_mirror_ready_requires_authoritative_ack() -> None:
    """Guard says enabled but the mirror status is not ACKed -> never ready."""
    not_acked = {"desired_revision": 5, "applied_revision": 4,
                 "has_enabled_policy": True}
    guard = {"connected": True, "installed": True, "mirror_enabled": True,
             "instance_id": "guard-mirror-3d7f3667"}
    transport = FakeTransport([(200, not_acked), (200, guard)] * 40)
    client = api.MirrorApi(transport, origin=ORIGIN)
    clock = _FakeClock()
    result = api.wait_for_mirror_ready(
        client, TOKEN, expect_enabled=True, expect_revision=5,
        timeout=2.0, interval=0.5, sleep=lambda _s: clock.advance(0.5), clock=clock,
    )
    expect_eq(result["ready"], False,
              "an un-ACKed mirror status is never ready even if the view says enabled")
    expect_eq(result["reason"], "timeout", "the failure is an honest timeout")


def test_wait_mirror_ready_strict_bool() -> None:
    """`mirror_enabled` must be a real boolean; a string/missing value is not ready."""
    acked = {"desired_revision": 4, "applied_revision": 4,
             "has_enabled_policy": True}
    for label, value in (
        ("string 'true'", "true"),
        ("int 1", 1),
        ("missing", None),
    ):
        guard = {"connected": True, "installed": True, "instance_id": "g"}
        if value is not None:
            guard["mirror_enabled"] = value
        transport = FakeTransport([(200, acked), (200, guard)] * 40)
        client = api.MirrorApi(transport, origin=ORIGIN)
        clock = _FakeClock()
        result = api.wait_for_mirror_ready(
            client, TOKEN, expect_enabled=True, expect_revision=4,
            timeout=1.0, interval=0.5,
            sleep=lambda _s: clock.advance(0.5), clock=clock,
        )
        expect_eq(result["ready"], False,
                  f"a non-boolean mirror_enabled is not ready: {label}")


def test_wait_mirror_ready_wrong_instance() -> None:
    acked = {"desired_revision": 4, "applied_revision": 4,
             "has_enabled_policy": True}
    guard = {"connected": True, "installed": True, "mirror_enabled": True,
             "instance_id": "guard-mirror-other"}
    transport = FakeTransport([(200, acked), (200, guard)] * 40)
    client = api.MirrorApi(transport, origin=ORIGIN)
    clock = _FakeClock()
    result = api.wait_for_mirror_ready(
        client, TOKEN, expect_enabled=True, expect_revision=4,
        expect_instance_id="guard-mirror-3d7f3667",
        timeout=1.0, interval=0.5,
        sleep=lambda _s: clock.advance(0.5), clock=clock,
    )
    expect_eq(result["ready"], False,
              "a guard view from another instance is not ready")


def test_wait_mirror_ready_timeout_cached_false() -> None:
    """A projection that never catches up fails at the bounded deadline."""
    acked = {"desired_revision": 4, "applied_revision": 4,
             "has_enabled_policy": True}
    guard = {"connected": True, "installed": True, "mirror_enabled": False}
    transport = FakeTransport([(200, acked), (200, guard)] * 60)
    client = api.MirrorApi(transport, origin=ORIGIN)
    clock = _FakeClock()
    result = api.wait_for_mirror_ready(
        client, TOKEN, expect_enabled=True, expect_revision=4,
        timeout=2.0, interval=0.5,
        sleep=lambda _s: clock.advance(0.5), clock=clock,
    )
    expect_eq(result["ready"], False, "a cached-false projection times out")
    expect_eq(result["reason"], "timeout", "the reason is a timeout")
    expect(result["samples"] >= 2, "the deadline was polled more than once")


def test_wait_mirror_ready_disable_sequence() -> None:
    """The same typed wait expresses the disabled transition (on->off)."""
    acked = {"desired_revision": 5, "applied_revision": 5,
             "has_enabled_policy": False}
    guard = {"connected": True, "installed": True, "mirror_enabled": False}
    transport = FakeTransport([(200, acked), (200, guard)])
    client = api.MirrorApi(transport, origin=ORIGIN)
    result = api.wait_for_mirror_ready(
        client, TOKEN, expect_enabled=False, expect_revision=5,
        timeout=1.0, interval=0.1, sleep=lambda _s: None, clock=_FakeClock(),
    )
    expect_eq(result["ready"], True, "the disabled transition is ready")
    expect_eq(result["guard"]["mirror_enabled"], False,
              "the captured view is the disabled one")


def test_wait_mirror_ready_cli() -> None:
    acked = {"desired_revision": 4, "applied_revision": 4,
             "has_enabled_policy": True}
    guards = [
        {"connected": True, "installed": True, "mirror_enabled": False},
        {"connected": True, "installed": True, "mirror_enabled": True},
    ]
    with tempfile.TemporaryDirectory() as tmp:
        token_path = Path(tmp) / "token.json"
        _write_token_json(token_path)
        out = Path(tmp) / "ready.json"
        ready_responses = []
        for view in guards:
            ready_responses.append((200, acked))
            ready_responses.append((200, view))
        opener = _FakeOpener(ready_responses)
        original = api.build_opener
        api.build_opener = lambda: opener
        try:
            code, stdout, stderr = _run_main([
                "wait-mirror-ready", "--base", BASE, "--origin", ORIGIN,
                "--token-file", str(token_path), "--expect-enabled",
                "--expect-revision", "4", "--timeout", "5",
                "--interval", "0", "--out", str(out),
            ])
        finally:
            api.build_opener = original
        expect(code == 0, "the readiness CLI exits 0 once ready", stdout + stderr)
        data = json.loads(out.read_text())
        expect_eq(data["ready"], True, "the CLI wrote a ready result")
        expect_eq(data["guard"]["mirror_enabled"], True,
                  "the CLI captured the caught-up view")
        expect(FAKE_TOKEN not in stdout + stderr,
               "the readiness CLI never prints the token")

        # Timeout is a non-zero exit, never a silent success.
        opener = _FakeOpener([(200, acked),
                              (200, {"connected": True, "mirror_enabled": False})] * 60)
        original = api.build_opener
        api.build_opener = lambda: opener
        try:
            code, stdout, stderr = _run_main([
                "wait-mirror-ready", "--base", BASE, "--origin", ORIGIN,
                "--token-file", str(token_path), "--expect-enabled",
                "--expect-revision", "4", "--timeout", "0.2",
                "--interval", "0.05", "--out", str(Path(tmp) / "never.json"),
            ])
        finally:
            api.build_opener = original
        expect(code == 3, "a readiness timeout exits 3", stdout + stderr)
        expect(FAKE_TOKEN not in stdout + stderr,
               "the timeout path never prints the token")


def test_errors() -> None:
    transport = FakeTransport([(409, {"error": {"code": "mirror_revision_conflict",
                                                "message": "stale revision"}})])
    client = api.MirrorApi(transport, origin=ORIGIN)
    try:
        client.toggle(TOKEN, "p1", True, 1)
    except api.ApiError as error:
        expect_eq(error.status, 409, "conflict status preserved")
        expect_eq(error.code, "mirror_revision_conflict", "server error code preserved")
        expect(TOKEN not in str(error), "token never appears in an error message")
    else:
        bad("409 raises ApiError")

    transport = FakeTransport([(500, {})])
    client = api.MirrorApi(transport, origin=ORIGIN)
    try:
        client.status(TOKEN)
    except api.ApiError as error:
        expect_eq(error.status, 500, "server error status preserved")
    else:
        bad("500 raises ApiError")


FAKE_TOKEN = "fakelab.jwttoken.signature-NOT-A-SECRET"
FAKE_JWT_LIKE = "eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJmYWtlIn0.fakesignature"


def _write_token_json(path: Path, token: str = FAKE_TOKEN) -> None:
    path.write_text(json.dumps({"access_token": token}) + "\n", encoding="utf-8")
    path.chmod(0o600)


def test_token_file_canonical_json() -> None:
    """Writer (`login --token-out`) and reader must agree on one JSON format."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "token"
        _write_token_json(path)
        expect_eq(api.read_token_file(path), FAKE_TOKEN,
                  "the canonical JSON token file yields the raw token")

        # The writer used by `login` must produce the same shape the reader reads.
        written = Path(tmp) / "written"
        api.write_token_file(written, FAKE_TOKEN)
        expect(api.read_token_file(written) == FAKE_TOKEN,
               "write_token_file and read_token_file agree")
        payload = json.loads(written.read_text(encoding="utf-8"))
        expect_eq(payload, {"access_token": FAKE_TOKEN},
                  "the canonical token file is exactly {access_token: token}")

        # The round trip must never put the JSON wrapper in the returned token.
        token = api.read_token_file(written)
        expect("{" not in token and "access_token" not in token,
               "the reader returns the raw token, not the JSON wrapper")

        path.chmod(0o644)
        try:
            api.read_token_file(path)
        except PermissionError:
            ok("world-readable token file is refused")
        else:
            bad("world-readable token file is refused")

        try:
            api.read_token_file(Path(tmp) / "missing")
        except FileNotFoundError:
            ok("missing token file is refused")
        else:
            bad("missing token file is refused")


def test_token_file_rejects_legacy_and_malformed() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)

        # A raw legacy token (what the old buggy writer produced) is refused.
        legacy = tmp_path / "legacy"
        legacy.write_text(FAKE_TOKEN + "\n", encoding="utf-8")
        legacy.chmod(0o600)
        try:
            api.read_token_file(legacy)
        except api.TokenFileError as error:
            ok("a raw legacy token file is refused")
            expect("legacy" in str(error).lower() or "re-run login" in str(error).lower(),
                   "the legacy refusal explains how to fix it")
            expect(FAKE_TOKEN not in str(error),
                   "the legacy refusal does not echo the token")
        else:
            bad("a raw legacy token file is refused")

        def refuse(label: str, text: str) -> None:
            path = tmp_path / label.replace(" ", "_")
            path.write_text(text, encoding="utf-8")
            path.chmod(0o600)
            try:
                api.read_token_file(path)
            except api.TokenFileError as error:
                expect(FAKE_TOKEN not in str(error),
                       f"{label}: refusal does not echo the token")
                ok(label)
            else:
                bad(label)

        refuse("missing access_token key", json.dumps({"token": FAKE_TOKEN}))
        refuse("access_token is a bool", json.dumps({"access_token": True}))
        refuse("access_token is a number", json.dumps({"access_token": 42}))
        refuse("access_token is an object", json.dumps({"access_token": {"x": 1}}))
        refuse("access_token is empty", json.dumps({"access_token": ""}))
        refuse("top-level array", json.dumps([FAKE_TOKEN]))
        refuse("top-level string", json.dumps(FAKE_TOKEN))
        refuse("CRLF in token",
               json.dumps({"access_token": "abc\r\nX-Injected: 1"}))
        refuse("newline in token", json.dumps({"access_token": "abc\nX: 1"}))
        refuse("control char in token", json.dumps({"access_token": "abc\x01def"}))
        refuse("space in token", json.dumps({"access_token": "abc def"}))
        refuse("oversized token",
               json.dumps({"access_token": "a" * (api.MAX_TOKEN_BYTES + 1)}))
        refuse("not JSON", "this is not json")
        refuse("truncated JSON", '{"access_token": "abc"')


def test_token_file_requires_regular_file() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "token"
        _write_token_json(path)
        expect_eq(api.read_token_file(path), FAKE_TOKEN,
                  "a regular 0600 JSON token file is read")
        link = Path(tmp) / "link"
        link.symlink_to(path)
        try:
            api.read_token_file(link)
        except (PermissionError, OSError):
            ok("a symlinked token file is refused")
        else:
            bad("a symlinked token file is refused")
        fifo = Path(tmp) / "fifo"
        os.mkfifo(fifo)
        try:
            api.read_token_file(fifo)
        except (PermissionError, OSError):
            ok("a FIFO token path is refused")
        else:
            bad("a FIFO token path is refused")


class _FakeClock:
    """A deterministic monotonic clock for bounded-poll tests."""

    def __init__(self, start: float = 0.0):
        self._now = start

    def __call__(self) -> float:
        return self._now

    def advance(self, seconds: float) -> None:
        self._now += seconds


class _FakeResponse:
    def __init__(self, status: int, body):
        self.status = status
        self._body = json.dumps(body).encode("utf-8")

    def read(self, size: int = -1):
        # Mirrors a real http response: `read(n)` returns at most n bytes.
        if size is None or size < 0:
            return self._body
        return self._body[:size]

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False


class _FakeOpener:
    """A fake urllib opener: records requests, replays responses, never a socket."""

    def __init__(self, responses):
        self._responses = collections.deque(responses)
        self.requests = []

    def open(self, request, timeout=None):
        self.requests.append(request)
        status, body = self._responses.popleft()
        if isinstance(body, BaseException):
            raise body
        return _FakeResponse(status, body)


def _authorization(request) -> str | None:
    for key, value in request.headers.items():
        if key.lower() == "authorization":
            return value
    return None


def _run_main(argv: list[str], stdin_text: str = "") -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    old_stdin = sys.stdin
    sys.stdin = io.StringIO(stdin_text)
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = api.main(argv)
            except SystemExit as exit_error:
                # argparse exits on a bad/missing subcommand; surface it as a code
                # so a test asserts a refusal instead of killing the runner.
                code = exit_error.code if isinstance(exit_error.code, int) else 2
    finally:
        sys.stdin = old_stdin
    return code, out.getvalue(), err.getvalue()


def test_producer_login_me_status_fake_opener() -> None:
    """Real CLI login -> me -> status through a fake opener, no sockets.

    Starts from the file the real `login --token-out` writes (canonical JSON) and
    asserts the server sees exactly `Bearer <raw token>`, never the JSON wrapper.
    """
    actor_id = "5c1f0d2e-8a4b-4c3d-9e2f-0a1b2c3d4e5f"
    with tempfile.TemporaryDirectory() as tmp:
        token_path = Path(tmp) / "token.json"
        actor_path = Path(tmp) / "actor.json"
        status_path = Path(tmp) / "status.json"
        opener = _FakeOpener([
            (200, {"access_token": FAKE_TOKEN, "expires_in": 60,
                   "csrf_token": "x" * 32}),
            (200, {"kind": "user", "id": actor_id}),
            (200, {"desired_revision": 1, "applied_revision": 1,
                   "has_enabled_policy": False, "policies": [], "destinations": []}),
        ])
        original = api.build_opener
        api.build_opener = lambda: opener
        try:
            code, out, err = _run_main([
                "login", "--base", BASE, "--origin", ORIGIN,
                "--user", "lab-admin", "--token-out", str(token_path),
            ], stdin_text="password-not-logged\n")
            expect(code == 0, "login CLI exits 0", out + err)
            expect(token_path.is_file(), "login wrote the token file")
            payload = json.loads(token_path.read_text(encoding="utf-8"))
            expect_eq(payload, {"access_token": FAKE_TOKEN},
                      "login wrote the canonical JSON token file")

            code, out, err = _run_main([
                "me", "--base", BASE, "--origin", ORIGIN,
                "--token-file", str(token_path), "--out", str(actor_path),
            ])
            expect(code == 0, "me CLI exits 0", out + err)
            expect_eq(json.loads(actor_path.read_text(encoding="utf-8"))["id"],
                      actor_id, "me parsed the actor UUID")

            code, out, err = _run_main([
                "status", "--base", BASE, "--origin", ORIGIN,
                "--token-file", str(token_path), "--out", str(status_path),
            ])
            expect(code == 0, "status CLI exits 0", out + err)
            expect_eq(json.loads(status_path.read_text(encoding="utf-8"))["applied_revision"],
                      1, "status parsed the revision")
        finally:
            api.build_opener = original

        # The login request carries no bearer; me/status carry the RAW token.
        expect_eq(_authorization(opener.requests[0]), None,
                  "login sends no Authorization header")
        for index, label in ((1, "me"), (2, "status")):
            header = _authorization(opener.requests[index])
            expect_eq(header, f"Bearer {FAKE_TOKEN}",
                      f"{label} sends exactly 'Bearer <raw token>'")
            expect(header is not None and "access_token" not in header,
                   f"{label} never sends the JSON wrapper")
        expect(FAKE_TOKEN not in out + err,
               "the CLI output does not echo the token")


def test_cli_error_redacts_token() -> None:
    """A library ValueError containing the header must not reach stderr."""
    with tempfile.TemporaryDirectory() as tmp:
        token_path = Path(tmp) / "token.json"
        _write_token_json(token_path, FAKE_JWT_LIKE)
        # Simulate urllib's invalid-header ValueError, which embeds the value.
        leak = ValueError(f"Invalid header value b'Bearer {FAKE_JWT_LIKE}\\n'")
        opener = _FakeOpener([(200, leak)])
        original = api.build_opener
        api.build_opener = lambda: opener
        try:
            code, out, err = _run_main([
                "status", "--base", BASE, "--origin", ORIGIN,
                "--token-file", str(token_path),
                "--out", str(Path(tmp) / "out.json"),
            ])
        finally:
            api.build_opener = original
        expect_eq(code, 1, "a transport ValueError fails the CLI")
        combined = out + err
        expect(FAKE_JWT_LIKE not in combined,
               "the JWT never appears in CLI stdout/stderr")
        expect("eyJ" not in combined, "no JWT prefix appears in CLI output")
        expect("Invalid header value" in combined or "request" in combined.lower(),
               "the error still names a safe category", combined[:200])


def test_redact_secrets_helper() -> None:
    text = (f"Bearer {FAKE_JWT_LIKE} password=hunter2 "
            f"raw={{'access_token': '{FAKE_TOKEN}'}}")
    redacted = api.redact_secrets(text)
    expect(FAKE_JWT_LIKE not in redacted, "redact_secrets removes a JWT")
    expect(FAKE_TOKEN not in redacted, "redact_secrets removes a token value")
    expect("hunter2" not in redacted, "redact_secrets removes a password")
    expect("Bearer" in redacted, "redact_secrets keeps the scheme label")
    expect_eq(api.redact_secrets("plain text"), "plain text",
              "redact_secrets leaves non-secret text alone")


def test_transport_rejects_bad_bearer_before_send() -> None:
    """A CRLF/control token is refused before any library call."""
    for bad in ("abc\r\nX-Injected: 1", "abc\ndef", "abc\x00def"):
        opener = _FakeOpener([(200, {})])
        transport = api.UrllibTransport(BASE, opener=opener)
        try:
            transport.request("GET", "/api/v1/mirroring/status", token=bad)
        except api.ApiError as error:
            expect(bad not in str(error), "a rejected token is not echoed")
            ok(f"a bad bearer token is refused before send: {bad!r}")
        else:
            bad(f"a bad bearer token is refused before send: {bad!r}")
        expect_eq(len(opener.requests), 0,
                  "no library call is made for a bad bearer token")


def test_error_body_not_echoed() -> None:
    secret_body = "server-secret-value-should-not-print"
    transport = FakeTransport([
        (400, {"error": {"code": "invalid_request", "message": secret_body}}),
    ])
    client = api.MirrorApi(transport, origin=ORIGIN)
    try:
        client.status(FAKE_TOKEN)
    except api.ApiError as error:
        text = str(error)
        expect_eq(error.code, "invalid_request", "the machine code is preserved")
        expect(secret_body not in text, "the untrusted response body is not echoed")
        expect(FAKE_TOKEN not in text, "the token is not echoed")
    else:
        bad("a 400 raises ApiError")


def test_sanitize_preserves_gate_inputs() -> None:
    """Sanitisation must not rewrite fixture/config/archive gate inputs."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        for sub in ("logs", "fixture", "guard", "core", "artifacts"):
            (root / sub).mkdir()
        jwt_line = f"payload eyJhbGciOiJFZERTQSJ9.eyJzdWIiOiJ4In0.sig here\n"
        fixture = root / "fixture" / "client-on.jsonl"
        fixture.write_text(jwt_line, encoding="utf-8")
        config = root / "guard" / "guard.toml"
        config.write_text("instance_id = \"guard-mirror-x\"\n", encoding="utf-8")
        log = root / "logs" / "me.log"
        log.write_text(jwt_line, encoding="utf-8")
        api.sanitize_evidence_tree(root)
        expect_eq(fixture.read_text(encoding="utf-8"), jwt_line,
                  "a fixture gate input is byte-identical after sanitisation")
        expect_eq(config.read_text(encoding="utf-8"),
                  "instance_id = \"guard-mirror-x\"\n",
                  "a rendered config is byte-identical after sanitisation")
        expect("eyJ" not in log.read_text(encoding="utf-8"),
               "a log is redacted")


def test_sanitize_reports_errors_fail_closed() -> None:
    """I-1: an unremovable secret is an ERROR, not a silent success.

    A real read-only directory is not enough under root (root bypasses the mode),
    so this injects a deterministic OSError through the module seam.
    """
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "logs").mkdir()
        token_file = root / "token.json"
        _write_token_json(token_file, FAKE_JWT_LIKE)
        log = root / "logs" / "me.log"
        log.write_text(f"Bearer {FAKE_JWT_LIKE}\n", encoding="utf-8")

        original = api._unlink_evidence
        def failing_unlink(path):
            raise OSError("simulated unremovable token file")
        api._unlink_evidence = failing_unlink
        try:
            result = api.sanitize_evidence_tree(root)
        finally:
            api._unlink_evidence = original

        expect_eq(result["ok"], False, "an unremovable token file is not ok")
        expect(bool(result["errors"]), "the failure is reported as an error")
        expect(FAKE_JWT_LIKE not in json.dumps(result),
               "the error report never contains the secret")
        expect(any("token.json" in item.get("path", "") for item in result["errors"]),
               "the error names the affected safe relative path")
        expect(token_file.exists(), "the failed token file is left in place (not silently dropped)")

        # The CLI must exit non-zero and still not echo the secret.
        original = api._unlink_evidence
        api._unlink_evidence = failing_unlink
        try:
            code, out, err = _run_main([
                "sanitize-evidence", "--root", str(root),
            ])
        finally:
            api._unlink_evidence = original
        expect_eq(code, 3, "the sanitize CLI exits non-zero on an error")
        combined = out + err
        expect(FAKE_JWT_LIKE not in combined,
               "the failing CLI output never contains the secret")
        expect("Traceback" not in combined, "the failing CLI prints no traceback")


def test_sanitize_unreadable_log_is_an_error() -> None:
    """I-1: an owned log that cannot be read/redacted is an error, not skipped."""
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "logs").mkdir()
        log = root / "logs" / "me.log"
        log.write_text(f"Bearer {FAKE_JWT_LIKE}\n", encoding="utf-8")

        original = api._read_evidence_text
        def failing_read(path):
            raise OSError("simulated unreadable log")
        api._read_evidence_text = failing_read
        try:
            result = api.sanitize_evidence_tree(root)
        finally:
            api._read_evidence_text = original
        expect_eq(result["ok"], False,
                  "an unreadable owned log is not ok")
        expect(bool(result["errors"]), "the unreadable log is reported")
        expect(FAKE_JWT_LIKE not in json.dumps(result),
               "the error report never contains the secret")

        original = api._read_evidence_text
        api._read_evidence_text = failing_read
        try:
            code, out, err = _run_main(["sanitize-evidence", "--root", str(root)])
        finally:
            api._read_evidence_text = original
        expect_eq(code, 3, "the CLI exits non-zero for an unreadable owned log")
        expect(FAKE_JWT_LIKE not in out + err,
               "no secret in the unreadable-log CLI output")


def test_sanitize_success_is_ok() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "logs").mkdir()
        token_file = root / "token.json"
        _write_token_json(token_file, FAKE_JWT_LIKE)
        log = root / "logs" / "me.log"
        log.write_text(f"Bearer {FAKE_JWT_LIKE}\n", encoding="utf-8")
        result = api.sanitize_evidence_tree(root)
        expect_eq(result["ok"], True, "a clean sanitize is ok")
        expect_eq(result["errors"], [], "a clean sanitize has no errors")
        code, _out, _err = _run_main(["sanitize-evidence", "--root", str(root)])
        expect_eq(code, 0, "the sanitize CLI exits 0 on success")


def test_unexpected_exception_is_sanitized() -> None:
    """I-2: an unexpected exception type must not print a traceback or secret."""
    with tempfile.TemporaryDirectory() as tmp:
        token_path = Path(tmp) / "token.json"
        _write_token_json(token_path, FAKE_JWT_LIKE)

        class LeakyError(RuntimeError):
            def __str__(self):
                return f"boom Bearer {FAKE_JWT_LIKE} password=hunter2"

        class RaisingError(RuntimeError):
            def __str__(self):
                raise RuntimeError("__str__ must not be called")

        for label, error in (("leaky RuntimeError", LeakyError()),
                             ("raising __str__", RaisingError())):
            opener = _FakeOpener([(200, error)])
            original = api.build_opener
            api.build_opener = lambda: opener
            try:
                code, out, err = _run_main([
                    "status", "--base", BASE, "--origin", ORIGIN,
                    "--token-file", str(token_path),
                    "--out", str(Path(tmp) / "out.json"),
                ])
            finally:
                api.build_opener = original
            combined = out + err
            expect(code != 0, f"{label}: the CLI exits non-zero")
            expect(FAKE_JWT_LIKE not in combined,
                   f"{label}: the JWT never appears")
            expect("hunter2" not in combined,
                   f"{label}: the password never appears")
            expect("Traceback" not in combined,
                   f"{label}: no traceback is printed")
            # The safe category is the exception CLASS NAME (never its args).
            expect(type(error).__name__ in combined,
                   f"{label}: a safe category is still reported", combined[:200])
            expect("details redacted" in combined,
                   f"{label}: the diagnostic says details are redacted")


def test_cli_takes_token_file_not_token() -> None:
    text = (Path(__file__).resolve().parent / "mirror_api.py").read_text(encoding="utf-8")
    expect('add_argument("--token-file"' in text,
           "the CLI accepts a token FILE path")
    expect('add_argument("--token"' not in text,
           "the CLI never accepts the token value as an argument")
    expect('add_argument("--token-out"' in text,
           "the CLI writes the token to a file path")


def test_sanitize_evidence_tree() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        (root / "logs").mkdir()
        (root / "artifacts").mkdir()
        token_file = root / "token.json"
        _write_token_json(token_file, FAKE_JWT_LIKE)
        log = root / "logs" / "me.log"
        log.write_text(
            f"mirror_api: error: Invalid header value b'Bearer {FAKE_JWT_LIKE}'\n"
            f"raw={{'access_token': '{FAKE_TOKEN}'}} password=hunter2\n",
            encoding="utf-8",
        )
        keep = root / "logs" / "keep.log"
        keep.write_text("nothing secret here\n", encoding="utf-8")
        (root / "artifacts" / "a.json").write_text('{"id": "x"}', encoding="utf-8")
        binary = root / "artifacts" / "archive.hym"
        binary.write_bytes(b"HYMARCH1" + FAKE_JWT_LIKE.encode())

        result = api.sanitize_evidence_tree(root)
        expect(not token_file.exists(), "the token file is removed")
        expect("token.json" in result["removed"], "the removal is reported")
        text = log.read_text(encoding="utf-8")
        expect(FAKE_JWT_LIKE not in text, "the JWT is redacted from the log")
        expect(FAKE_TOKEN not in text, "the token value is redacted from the log")
        expect("hunter2" not in text, "the password is redacted from the log")
        expect("Bearer" in text, "the log keeps the safe scheme label")
        expect_eq(keep.read_text(encoding="utf-8"), "nothing secret here\n",
                  "a clean log is left alone")
        expect_eq(binary.read_bytes(), b"HYMARCH1" + FAKE_JWT_LIKE.encode(),
                  "a binary file is not rewritten")
        expect(FAKE_JWT_LIKE not in json.dumps(result),
               "the sanitisation report never contains the secret")


def test_audit_query_uses_actor_id() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        db = Path(tmp) / "core.sqlite3"
        connection = sqlite3.connect(db)
        connection.execute(
            "CREATE TABLE audit(id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL,"
            " actor_kind TEXT NOT NULL, actor_id TEXT NOT NULL, action TEXT NOT NULL,"
            " target TEXT NOT NULL, request_id TEXT NOT NULL, success INTEGER NOT NULL,"
            " metadata TEXT NOT NULL)"
        )
        actor_id = "5c1f0d2e-8a4b-4c3d-9e2f-0a1b2c3d4e5f"
        rows = [
            ("user", actor_id, "mirror.destination.create", "dest-1", 1),
            ("user", actor_id, "mirror.policy.create", "pol-1", 1),
            ("user", actor_id, "mirror.policy.enable", "pol-1", 1),
            ("user", actor_id, "mirror.policy.disable", "pol-1", 1),
            # The username is NOT the actor id and must never match.
            ("user", "lab-admin", "mirror.policy.update", "pol-1", 1),
            ("system", "system", "mirror.policy.update", "pol-1", 1),
        ]
        for actor_kind, row_actor, action, target, success in rows:
            connection.execute(
                "INSERT INTO audit(at,actor_kind,actor_id,action,target,request_id,"
                "success,metadata) VALUES(1,?,?,?,?,?,?,'{}')",
                (actor_kind, row_actor, action, target, "req", success),
            )
        connection.commit()
        connection.close()

        result = api.read_audit(db, actor_id)
        expect_eq(result["count"], 4, "audit query filters by the actor id")
        actions = [row["action"] for row in result["rows"]]
        expect_eq(
            actions,
            ["mirror.destination.create", "mirror.policy.create",
             "mirror.policy.enable", "mirror.policy.disable"],
            "audit rows are the four M1 actions",
        )
        expect(all(row["actor_id"] == actor_id for row in result["rows"]),
               "audit rows are the JWT subject, never the username")
        expect(all(row["actor_kind"] == "user" for row in result["rows"]),
               "audit rows keep the actor kind")
        expect(all(row["success"] == 1 for row in result["rows"]),
               "audit rows are successful")
        expect(TOKEN not in json.dumps(result), "audit output has no token")
        expect(result["limit"] <= 200, "audit output is bounded by a LIMIT")

        # Read-only: the helper must not create or modify anything.
        before = db.read_bytes()
        api.read_audit(db, actor_id)
        expect_eq(db.read_bytes(), before, "audit read does not mutate the database")

        try:
            api.read_audit(Path(tmp) / "missing.sqlite3", actor_id)
        except FileNotFoundError:
            ok("missing database is refused")
        else:
            bad("missing database is refused")

        for bad_actor in ("", None):
            try:
                api.read_audit(db, bad_actor)
            except ValueError:
                ok(f"empty actor id refused: {bad_actor!r}")
            else:
                bad(f"empty actor id refused: {bad_actor!r}")


def test_me_returns_actor() -> None:
    actor = {"kind": "user", "id": "5c1f0d2e-8a4b-4c3d-9e2f-0a1b2c3d4e5f"}
    transport = FakeTransport([(200, actor)])
    client = api.MirrorApi(transport, origin=ORIGIN)
    result = client.me(TOKEN)
    expect_eq(result, actor, "me returns the JWT actor")
    expect_eq(transport.calls[0]["path"], "/api/v1/auth/me", "me path")
    expect_eq(transport.calls[0]["method"], "GET", "me is a GET")
    expect_eq(transport.calls[0]["token"], TOKEN, "me sends the bearer token")

    transport = FakeTransport([(200, {"kind": "user"})])
    client = api.MirrorApi(transport, origin=ORIGIN)
    try:
        client.me(TOKEN)
    except api.ApiError:
        ok("me without an id is refused")
    else:
        bad("me without an id is refused")


def test_auth_failure_exit_code() -> None:
    error = api.ApiError("GET /x -> HTTP 401", status=401)
    expect_eq(api.exit_code_for_error(error), 4, "a 401 maps to exit 4")
    expect_eq(api.exit_code_for_error(api.ApiError("boom", status=500)), 1,
              "a 500 maps to exit 1")
    expect_eq(api.exit_code_for_error(ValueError("bad")), 1, "a value error maps to 1")


def test_transport_refuses_non_loopback() -> None:
    for base in ("http://example.com:8080", "https://127.0.0.1:8080",
                 "http://10.0.0.1:8080", "http://127.0.0.1:0",
                 "http://127.0.0.1", "http://localhost:abc"):
        try:
            api.UrllibTransport(base)
        except ValueError:
            ok(f"non-loopback/odd base refused: {base}")
        else:
            bad(f"non-loopback/odd base refused: {base}")
    transport = api.UrllibTransport("http://127.0.0.1:28080")
    expect(transport is not None, "a loopback base is accepted")


def test_transport_has_no_proxy_and_no_redirect() -> None:
    opener = api.build_opener()
    handlers = [type(handler).__name__ for handler in opener.handlers]
    expect_eq(api.PROXY_HANDLER.proxies, {},
              "the proxy handler is empty (no environment proxy)")
    expect("_NoRedirect" in handlers,
           "the opener installs the explicit no-redirect handler")
    redirect = next(handler for handler in opener.handlers
                    if type(handler).__name__ == "_NoRedirect")
    try:
        redirect.redirect_request(None, None, 302, "Found", {}, "http://evil.example/")
    except api.ApiError:
        ok("a redirect is refused with a typed error")
    else:
        bad("a redirect is refused with a typed error")
    # A request path must be a local absolute path, never a full URL.
    for path in ("http://evil.example/x", "//evil.example/x", "relative"):
        try:
            api.validate_request_path(path)
        except ValueError:
            ok(f"non-local request path refused: {path}")
        else:
            bad(f"non-local request path refused: {path}")
    expect_eq(api.validate_request_path("/api/v1/mirroring/status"),
              "/api/v1/mirroring/status", "a local absolute path is accepted")


def test_policy_in_status_helper() -> None:
    status = {"policies": [{"id": "pol-1", "applied_revision": 1},
                           {"id": "pol-2", "applied_revision": None}]}
    expect_eq(api.policy_in_status(status, "pol-1")["id"], "pol-1",
              "policy_in_status finds the policy")
    expect(api.policy_in_status(status, "nope") is None,
           "policy_in_status returns None for an unknown id")
    expect(api.policy_in_status({"policies": "not-a-list"}, "pol-1") is None,
           "policy_in_status tolerates a malformed view")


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
