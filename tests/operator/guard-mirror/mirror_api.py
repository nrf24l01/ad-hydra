#!/usr/bin/env python3
"""Typed Core mirroring HTTP client for the guard-mirror gate.

The client is pure Python: :class:`UrllibTransport` is the only part that opens
a socket, and it is used only at runtime on the authorized lab host. Tests inject
an in-memory transport instead.

Guarantees that matter for the gate:

* request bodies are built by explicit builders, so they match the server's
  ``deny_unknown_fields`` DTOs exactly (no accidental extra key);
* the access token is passed only in the ``Authorization`` header and is never
  written to an artifact, a log line or an exception message;
* the token file is one canonical, bounded JSON object
  ``{"access_token": "<raw token>"}`` (0600, no symlink). ``login --token-out``
  writes it and every read strictly parses it; a raw legacy token is refused.
  The token is validated as header-safe before any library call, and error text
  is secret-scrubbed so a library ``ValueError`` cannot echo the header;
* ``read_audit`` opens SQLite with ``mode=ro`` and never mutates the database;
* nothing here decides a gate: the caller evaluates the returned data.

Subcommands (runtime only):
  login        password on stdin -> 0600 token file
  dest-create  create a managed-archive destination
  policy-create create one metadata-only policy (disabled)
  toggle       enable/disable one policy with optimistic concurrency
  status       GET /api/v1/mirroring/status
  guard-status GET /api/v1/system/guard
  history      GET /api/v1/mirroring/history
  wait-applied poll until applied_revision == desired_revision
  audit        read-only SQLite audit rows for one actor
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sqlite3
import sys
import time
import http.client
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
import stat

sys.path.insert(0, str(Path(__file__).resolve().parent))

from mirror_config import POLICY_LIMITS, case_spec, validate_limits  # noqa: E402

DEFAULT_LIMITS: dict[str, int] = dict(POLICY_LIMITS)

# M1 audit actions. `mirror_acceptance.py` cross-checks this tuple against its
# own contract, so the two lists cannot drift.
AUDIT_ACTIONS = (
    "mirror.destination.create",
    "mirror.policy.create",
    "mirror.policy.enable",
    "mirror.policy.disable",
)

# A token is a bearer credential, never an arbitrary string. The canonical token
# file is a bounded JSON object `{"access_token": "<raw token>"}`, written 0600
# by `login --token-out` and read strictly by every later subcommand.
MAX_TOKEN_BYTES = 8192
MAX_TOKEN_FILE_BYTES = 64 * 1024
# Every response read is bounded: a hostile/looping Core cannot make the harness
# allocate without limit.
MAX_RESPONSE_BYTES = 4 * 1024 * 1024
TOKEN_FILE_KEY = "access_token"
TOKEN_FILE_FORMAT = "json-access_token-v1"

_ALLOWED_TRANSPORTS = ("tcp", "udp")
_DIRECTIONS = ("client_to_server", "server_to_client")
_MAX_NAME = 200
_MAX_ID = 128


class ApiError(RuntimeError):
    """A typed HTTP failure. Never carries the token or the request headers."""

    def __init__(self, message: str, *, status: int | None = None,
                 code: str | None = None):
        super().__init__(message)
        self.status = status
        self.code = code


class TokenFileError(ValueError):
    """A token file/credential is unusable. Its message never echoes the token."""


def _check_name(value: str, what: str = "name") -> str:
    if not isinstance(value, str) or not 1 <= len(value.encode()) <= _MAX_NAME:
        raise ValueError(f"{what} must be 1..={_MAX_NAME} bytes")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        raise ValueError(f"{what} contains a control character")
    return value


def _check_id(value: str, what: str) -> str:
    if not isinstance(value, str) or not 1 <= len(value.encode()) <= _MAX_ID:
        raise ValueError(f"{what} must be 1..={_MAX_ID} bytes")
    return value


def _check_port(value: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= 65535:
        raise ValueError("port must be 1..=65535")
    return value


def is_canonical_uuid(value: str) -> bool:
    """Canonical lowercase UUID v1..v5, matching the domain's archive-id rule."""
    import re

    return bool(
        re.fullmatch(
            r"[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}",
            value or "",
        )
    )


def destination_body(name: str, archive_id: str, *, enabled: bool = True) -> dict:
    _check_name(name)
    if not is_canonical_uuid(archive_id):
        raise ValueError("archive_id must be a canonical lowercase UUID")
    # Exactly DestinationInput: name, kind{kind,archive_id}, enabled. A managed
    # archive never carries a credential reference.
    return {
        "name": name,
        "kind": {"kind": "managed_archive", "archive_id": archive_id},
        "enabled": bool(enabled),
    }


def policy_body(
    *,
    name: str,
    service_id: str,
    transport: str,
    port: int,
    destination_id: str,
    limits: dict,
    enabled: bool = False,
    directions: tuple[str, ...] = _DIRECTIONS,
    capture_level: str = "metadata_only",
    redaction: str = "metadata_only",
    expected_revision: int = 0,
) -> dict:
    _check_name(name)
    _check_id(service_id, "service_id")
    _check_id(destination_id, "destination_id")
    if transport not in _ALLOWED_TRANSPORTS:
        raise ValueError(f"transport must be one of {_ALLOWED_TRANSPORTS}")
    _check_port(port)
    if capture_level not in ("metadata_only", "preview", "full_frame"):
        raise ValueError("capture_level must be metadata_only, preview or full_frame")
    if redaction != "metadata_only":
        raise ValueError("M1 policies are metadata-only")
    problems = validate_limits(limits)
    if problems:
        raise ValueError("invalid limits: " + "; ".join(problems))
    if not directions or any(item not in _DIRECTIONS for item in directions):
        raise ValueError("directions must be a non-empty subset of the two directions")
    if not isinstance(expected_revision, int) or expected_revision < 0:
        raise ValueError("expected_revision must be a non-negative integer")
    # Exactly PolicyInput. `capture_level` is a plain enum string; `redaction`
    # is internally tagged (`{"kind": ...}`).
    return {
        "name": name,
        "enabled": bool(enabled),
        "selection": {
            "service_ids": [service_id],
            "directions": list(directions),
            "transport": transport,
            "local_ports": [port],
            "remote_ports": [],
        },
        "capture_level": capture_level,
        "redaction": {"kind": redaction},
        "destination_id": destination_id,
        "limits": {key: int(limits[key]) for key in DEFAULT_LIMITS},
        "expected_revision": int(expected_revision),
    }


def toggle_body(enabled: bool, expected_revision: int) -> dict:
    if not isinstance(expected_revision, int) or expected_revision < 0:
        raise ValueError("expected_revision must be a non-negative integer")
    return {"enabled": bool(enabled), "expected_revision": int(expected_revision)}


def raw_approval_body(approved: bool) -> dict:
    return {"approved": bool(approved)}


class MirrorApi:
    """Thin typed wrapper over a transport object."""

    def __init__(self, transport, *, origin: str):
        self._transport = transport
        self._origin = origin

    # -- auth ------------------------------------------------------------
    def login(self, username: str, password: str) -> str:
        status, payload = self._transport.request(
            "POST",
            "/api/v1/auth/login",
            body={"username": username, "password": password},
            origin=self._origin,
        )
        self._raise_for(status, payload, "POST /api/v1/auth/login")
        token = payload.get("access_token") if isinstance(payload, dict) else None
        if not isinstance(token, str) or not token:
            raise ApiError("login returned no access_token", status=status)
        return token

    def me(self, token: str) -> dict:
        """The JWT-derived actor (`GET /api/v1/auth/me`)."""
        actor = self._get(token, "/api/v1/auth/me")
        if not isinstance(actor.get("id"), str) or not actor["id"]:
            raise ApiError("me returned no actor id")
        return actor

    # -- reads -----------------------------------------------------------
    def status(self, token: str) -> dict:
        return self._get(token, "/api/v1/mirroring/status")

    def guard_status(self, token: str) -> dict:
        return self._get(token, "/api/v1/system/guard")

    def history(self, token: str, *, limit: int = 50) -> dict:
        if not 1 <= limit <= 200:
            raise ValueError("history limit must be 1..=200")
        return self._get(token, f"/api/v1/mirroring/history?limit={int(limit)}")

    def list_destinations(self, token: str) -> dict:
        return self._get(token, "/api/v1/mirroring/destinations")

    def list_policies(self, token: str) -> dict:
        return self._get(token, "/api/v1/mirroring/policies")

    # -- writes ----------------------------------------------------------
    def create_destination(self, token: str, body: dict) -> dict:
        return self._post(token, "/api/v1/mirroring/destinations", body)

    def create_policy(self, token: str, body: dict) -> dict:
        return self._post(token, "/api/v1/mirroring/policies", body)

    def toggle(self, token: str, policy_id: str, enabled: bool,
               expected_revision: int) -> dict:
        path = f"/api/v1/mirroring/policies/{urllib.parse.quote(policy_id, safe='')}/toggle"
        return self._post(token, path, toggle_body(enabled, expected_revision))

    def raw_approval(self, token: str, policy_id: str, approved: bool) -> dict:
        path = (
            f"/api/v1/mirroring/policies/{urllib.parse.quote(policy_id, safe='')}"
            "/raw-approval"
        )
        return self._post(token, path, raw_approval_body(approved))

    # -- internals -------------------------------------------------------
    def _get(self, token: str, path: str) -> dict:
        status, payload = self._transport.request("GET", path, token=token)
        self._raise_for(status, payload, f"GET {path.split('?')[0]}")
        if not isinstance(payload, dict):
            raise ApiError("response is not a JSON object", status=status)
        return payload

    def _post(self, token: str, path: str, body: dict) -> dict:
        status, payload = self._transport.request("POST", path, token=token, body=body)
        self._raise_for(status, payload, f"POST {path}")
        if not isinstance(payload, dict):
            raise ApiError("response is not a JSON object", status=status)
        return payload

    @staticmethod
    def _raise_for(status: int, payload, what: str) -> None:
        if 200 <= status < 300:
            return
        code = None
        if isinstance(payload, dict):
            error = payload.get("error")
            if isinstance(error, dict):
                code = error.get("code") if isinstance(error.get("code"), str) else None
        # The response body is untrusted and may contain secrets; keep only the
        # bounded machine code, never the free-text message.
        detail = code or "http_error"
        raise ApiError(f"{what} -> HTTP {status} ({detail})", status=status, code=code)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect: a lab request must never move to another URL."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ApiError(
            f"refusing HTTP redirect {code} to another URL", status=code
        )


# An empty ProxyHandler disables every proxy from the environment; an empty
# handler is a no-op that urllib may drop from `handlers`, so the object itself
# is exported for the test to assert the policy.
PROXY_HANDLER = urllib.request.ProxyHandler({})


def build_opener() -> urllib.request.OpenerDirector:
    """An opener that ignores proxy environment variables and redirects."""
    return urllib.request.build_opener(PROXY_HANDLER, _NoRedirect())


def validate_loopback_base(base: str) -> str:
    """Accept only an explicit loopback HTTP base with a numeric port."""
    parsed = urllib.parse.urlsplit(base)
    if parsed.scheme != "http":
        raise ValueError("Core base URL must use http")
    if parsed.username or parsed.password:
        raise ValueError("Core base URL must not carry credentials")
    if parsed.hostname not in ("127.0.0.1", "localhost"):
        raise ValueError("Core base URL must be an explicit loopback host")
    if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
        raise ValueError("Core base URL must not carry a path, query or fragment")
    try:
        port = parsed.port
    except ValueError as error:
        raise ValueError(f"Core base URL port is invalid: {error}") from None
    if port is None or not 1 <= port <= 65535:
        raise ValueError("Core base URL must carry a 1..65535 port")
    return f"http://{parsed.hostname}:{port}"


def validate_request_path(path: str) -> str:
    """Accept only a local absolute request path (never a full URL)."""
    if not isinstance(path, str) or not path.startswith("/") or path.startswith("//"):
        raise ValueError(f"request path must be a local absolute path: {path!r}")
    if urllib.parse.urlsplit(path).scheme or "\\" in path:
        raise ValueError(f"request path must not be a URL: {path!r}")
    return path


class UrllibTransport:
    """The only socket-using part. Loopback Core HTTP only, no proxy/redirect."""

    def __init__(self, base: str, *, timeout: float = 10.0, opener=None):
        self._base = validate_loopback_base(base)
        self._timeout = timeout
        # An injected opener is a test seam only; the default is the no-proxy,
        # no-redirect loopback opener.
        self._opener = opener if opener is not None else build_opener()

    def request(self, method, path, *, token=None, body=None, origin=None):
        path = validate_request_path(path)
        headers = {"Accept": "application/json"}
        data = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        safe_what = f"{method} {path.split('?')[0]}"
        if token is not None:
            # Validate before any library call so a malformed value can never be
            # echoed by http.client's own ValueError.
            try:
                valid = validate_bearer_token(token)
            except TokenFileError as error:
                raise ApiError(f"{safe_what} -> invalid bearer token: {error}") from None
            headers["Authorization"] = f"Bearer {valid}"
        if origin:
            headers["Origin"] = origin
        try:
            request = urllib.request.Request(
                self._base + path, data=data, headers=headers, method=method
            )
            with self._opener.open(request, timeout=self._timeout) as response:
                raw = response.read(MAX_RESPONSE_BYTES + 1)
                status = response.status
        except urllib.error.HTTPError as error:
            raw = error.read(MAX_RESPONSE_BYTES + 1)
            status = error.code
        except (urllib.error.URLError, TimeoutError) as error:
            raise ApiError(f"{safe_what} -> transport error: "
                           f"{type(error).__name__}") from None
        except ValueError:
            # http.client raises ValueError for an invalid header value and embeds
            # that value. Never propagate it: it can contain the bearer token.
            raise ApiError(f"{safe_what} -> request rejected before send "
                           "(invalid header or URL)") from None
        except (http.client.HTTPException, OSError) as error:
            raise ApiError(f"{safe_what} -> transport error: "
                           f"{type(error).__name__}") from None
        if len(raw) > MAX_RESPONSE_BYTES:
            raise ApiError(f"{safe_what} -> response larger than "
                           f"{MAX_RESPONSE_BYTES} bytes; refusing to parse")
        if not raw:
            return status, {}
        try:
            return status, json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return status, {}


_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*")
_BEARER_RE = re.compile(r"(?i)(Bearer\s+)[^\s\"']+")
_ACCESS_TOKEN_JSON_RE = re.compile(
    r"(?i)(['\"]?access_token['\"]?\s*[:=]\s*['\"])[^'\"]*(['\"])"
)
_PASSWORD_RE = re.compile(
    r"(?i)((?:password|passwd|secret)\s*[=:]\s*)[^\s\"',}]+"
)


def redact_secrets(text: str) -> str:
    """Remove bearer tokens, JWTs, token JSON values and passwords from text.

    Used only for diagnostics. It is deliberately conservative: it removes the
    value after `Bearer`, JWT-shaped strings, `access_token` JSON values and
    simple password assignments, and keeps the surrounding labels.
    """
    if not isinstance(text, str):
        return str(text)
    text = _BEARER_RE.sub(r"\1<REDACTED>", text)
    text = _JWT_RE.sub("<REDACTED-JWT>", text)
    text = _ACCESS_TOKEN_JSON_RE.sub(r"\1<REDACTED>\2", text)
    text = _PASSWORD_RE.sub(r"\1<REDACTED>", text)
    return text


def _header_safe(token: str) -> bool:
    """A bearer token must be visible non-space ASCII with no CR/LF/controls."""
    if not isinstance(token, str):
        return False
    if not 1 <= len(token.encode("utf-8")) <= MAX_TOKEN_BYTES:
        return False
    return all(0x21 <= ord(char) <= 0x7E for char in token)


def validate_bearer_token(token: str) -> str:
    """Validate a token before it is put in a header. Never echoes the value."""
    if not _header_safe(token):
        raise TokenFileError(
            "the access token is empty, too long, or contains whitespace/control "
            "characters; refusing to build an Authorization header"
        )
    return token


_TOKEN_FILE_NAMES = {"token.json", "token", "access_token", "access_token.json"}
_TEXT_SUFFIXES = (".log", ".json", ".jsonl", ".tsv", ".txt", ".md")
# Only the log subtree is rewritten. Fixture logs and rendered configs are gate
# inputs and must stay byte-identical, so they are never edited in place.
_REDACT_SUBTREES = {"logs"}


# Injectable seams so a deterministic fault can be simulated in tests without a
# real read-only directory (root bypasses file modes) or a broken host.
def _unlink_evidence(path: Path) -> None:
    path.unlink()


def _read_evidence_text(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _write_evidence_text(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8")


def sanitize_evidence_tree(root: str | os.PathLike[str]) -> dict:
    """Remove token files and redact secret patterns from text evidence.

    **Fails closed.** Every unlink/read/write/scan failure is collected in
    `errors` and the result carries `ok: false`; the CLI exits non-zero and the
    driver refuses to copy, verify, bind or export the evidence. Nothing here
    prints a secret: errors carry only a safe relative path and an error
    category, never file contents or the exception text.
    """
    base = Path(root)
    removed: list[str] = []
    redacted: list[str] = []
    errors: list[dict] = []

    def fail(path: Path, category: str) -> None:
        try:
            relative = str(path.relative_to(base))
        except ValueError:
            relative = "<outside-root>"
        errors.append({"path": relative, "category": category})

    if not base.is_dir():
        return {"ok": False, "removed": removed, "redacted": redacted,
                "errors": [{"path": "<root>", "category": "not_a_directory"}]}
    try:
        entries = sorted(base.rglob("*"))
    except OSError:
        return {"ok": False, "removed": removed, "redacted": redacted,
                "errors": [{"path": "<root>", "category": "scan_failed"}]}
    for path in entries:
        name = path.name
        if name in _TOKEN_FILE_NAMES:
            try:
                _unlink_evidence(path)
                removed.append(str(path.relative_to(base)))
            except OSError:
                # A secret we could not remove: never silently ignored.
                fail(path, "token_remove_failed")
            continue
        try:
            is_file = path.is_file()
        except OSError:
            fail(path, "stat_failed")
            continue
        if not is_file or path.is_symlink():
            continue
        relative = path.relative_to(base)
        if not relative.parts or relative.parts[0] not in _REDACT_SUBTREES:
            # Fixture/config/archive inputs are gate evidence: never rewritten.
            continue
        if not name.endswith(_TEXT_SUFFIXES):
            continue
        try:
            text = _read_evidence_text(path)
        except (OSError, UnicodeDecodeError):
            # An owned log we could not inspect may still contain a secret.
            fail(path, "log_read_failed")
            continue
        cleaned = redact_secrets(text)
        if cleaned != text:
            try:
                _write_evidence_text(path, cleaned)
                redacted.append(str(relative))
            except OSError:
                fail(path, "log_redact_failed")
    return {"ok": not errors, "removed": removed, "redacted": redacted,
            "errors": errors}


def exit_code_for_error(error: BaseException) -> int:
    """Map a typed failure to the CLI exit code. 401 -> 4 (retryable re-login)."""
    if isinstance(error, ApiError) and error.status == 401:
        return 4
    return 1


def _safe_str(error: BaseException) -> str:
    """`str(error)` only when it cannot leak or raise; otherwise a category."""
    try:
        return redact_secrets(str(error))
    except Exception:  # noqa: BLE001 - a hostile __str__ must not escape
        return "<unprintable>"


def safe_error_category(error: BaseException) -> str:
    """The class name only: no args, no `str()`, no traceback."""
    try:
        name = type(error).__name__
    except Exception:  # noqa: BLE001 - defensive
        name = "Exception"
    return f"error: {name} (details redacted)"


def describe_error(error: BaseException) -> str:
    """A safe, secret-free diagnostic for the CLI.

    Only our own typed messages are printed. Any unexpected exception prints its
    category only, never its args: a library ValueError can embed the header.
    """
    if isinstance(error, TokenFileError):
        return "invalid_token_file: " + _safe_str(error)
    if isinstance(error, ApiError):
        return "http_error: " + _safe_str(error)
    if isinstance(error, PermissionError):
        return "token_file_permission: the token file must be a private regular file"
    if isinstance(error, FileNotFoundError):
        return "token_file_missing: the token file does not exist"
    return safe_error_category(error)


def policy_in_status(status: dict, policy_id: str) -> dict | None:
    """Find one policy in a full `MirrorStatusView`; None when absent."""
    policies = status.get("policies") if isinstance(status, dict) else None
    if not isinstance(policies, list):
        return None
    for policy in policies:
        if isinstance(policy, dict) and policy.get("id") == policy_id:
            return policy
    return None


def wait_for_applied(
    client: MirrorApi,
    token: str,
    *,
    timeout: float = 15.0,
    interval: float = 0.25,
    require_enabled: bool = True,
    sleep=time.sleep,
    clock=time.monotonic,
) -> dict:
    """Poll ``/mirroring/status`` until the Guard ACK catches up.

    Returns a typed result; it never raises on a timeout, because "not applied"
    is a gate outcome, not an exception.
    """
    start = clock()
    samples = 0
    last: dict = {}
    while True:
        last = client.status(token)
        samples += 1
        desired = last.get("desired_revision")
        applied = last.get("applied_revision")
        enabled = bool(last.get("has_enabled_policy"))
        caught_up = (
            isinstance(desired, int)
            and isinstance(applied, int)
            and desired >= 1
            and applied == desired
        )
        if caught_up and (enabled or not require_enabled):
            return {
                "applied": True,
                "desired_revision": desired,
                "applied_revision": applied,
                "has_enabled_policy": enabled,
                "samples": samples,
            }
        if clock() - start >= timeout:
            return {
                "applied": False,
                "desired_revision": desired,
                "applied_revision": applied,
                "has_enabled_policy": enabled,
                "samples": samples,
                "reason": "timeout",
            }
        sleep(interval)


def _strict_bool(value) -> bool | None:
    """Return the bool only when it is a real JSON boolean, else None."""
    if value is True:
        return True
    if value is False:
        return False
    return None


def wait_for_mirror_ready(
    client: MirrorApi,
    token: str,
    *,
    expect_enabled: bool,
    expect_revision: int | None = None,
    expect_instance_id: str | None = None,
    timeout: float = 15.0,
    interval: float = 0.25,
    sleep=time.sleep,
    clock=time.monotonic,
) -> dict:
    """Bounded poll for the *backend* view to catch up with the authoritative ACK.

    Core's `/api/v1/system/guard` is a projection refreshed on the next reconcile
    tick (about 2 s), while `/api/v1/mirroring/status` is authoritative: its
    `applied_revision` only advances on a real Guard ACK. The run-2 failure read
    the projection 181 ms after the ACK and saw `mirror_enabled=false`.

    This wait requires, on the same iteration:

    * `/mirroring/status` still ACKed (`applied == desired`), and equal to
      `expect_revision` when supplied, with `has_enabled_policy` matching
      `expect_enabled`;
    * `/system/guard.mirror_enabled` is **exactly** the expected JSON boolean
      (a string, int or missing value is not ready);
    * `connected is True`;
    * `instance_id` equals `expect_instance_id` when supplied (never read another
      Guard's view).

    Returns a typed result. It never raises on timeout, never invents a field,
    and never weakens a gate: the caller must treat `ready: false` as a failure.
    """
    if not isinstance(expect_enabled, bool):
        raise ValueError("expect_enabled must be a bool")
    if expect_revision is not None and (
        not isinstance(expect_revision, int) or expect_revision < 1
    ):
        raise ValueError("expect_revision must be a positive integer")
    start = clock()
    samples = 0
    status: dict = {}
    guard: dict = {}
    last_reason = "not_polled"
    while True:
        status = client.status(token)
        guard = client.guard_status(token)
        samples += 1
        desired = status.get("desired_revision")
        applied = status.get("applied_revision")
        enabled_policy = _strict_bool(status.get("has_enabled_policy"))
        ack_ok = (
            isinstance(desired, int) and isinstance(applied, int)
            and desired >= 1 and applied == desired
            and enabled_policy is expect_enabled
        )
        if expect_revision is not None:
            ack_ok = ack_ok and desired == expect_revision
        view_enabled = _strict_bool(guard.get("mirror_enabled"))
        connected = guard.get("connected") is True
        instance_ok = True
        if expect_instance_id is not None:
            instance_ok = guard.get("instance_id") == expect_instance_id
        ready = ack_ok and view_enabled is expect_enabled and connected and instance_ok
        if ready:
            return {
                "ready": True,
                "expect_enabled": expect_enabled,
                "expect_revision": expect_revision,
                # Authoritative mirror status, flattened for convenience...
                "desired_revision": desired,
                "applied_revision": applied,
                "has_enabled_policy": enabled_policy,
                # ...and nested verbatim for an unambiguous source.
                "status": {
                    "desired_revision": desired,
                    "applied_revision": applied,
                    "has_enabled_policy": enabled_policy,
                },
                "guard": guard,
                "samples": samples,
                "waited_seconds": round(clock() - start, 3),
            }
        if not ack_ok:
            last_reason = "mirror_status_not_acked"
        elif view_enabled is None:
            last_reason = "mirror_enabled_not_a_bool"
        elif not connected:
            last_reason = "guard_not_connected"
        elif not instance_ok:
            last_reason = "guard_instance_mismatch"
        else:
            last_reason = "backend_view_not_updated"
        if clock() - start >= timeout:
            return {
                "ready": False,
                "reason": "timeout",
                "detail": last_reason,
                "expect_enabled": expect_enabled,
                "expect_revision": expect_revision,
                "desired_revision": desired,
                "applied_revision": applied,
                "has_enabled_policy": enabled_policy,
                "status": {
                    "desired_revision": desired,
                    "applied_revision": applied,
                    "has_enabled_policy": enabled_policy,
                },
                "guard": guard,
                "samples": samples,
                "waited_seconds": round(clock() - start, 3),
            }
        sleep(interval)


# ---------------------------------------------------------------------------
# Runtime-only helpers.
# ---------------------------------------------------------------------------

def write_token_file(path: str | os.PathLike[str], token: str) -> None:
    """Write the canonical token file: 0600 JSON `{"access_token": token}`.

    Uses `O_NOFOLLOW` and `fchmod` so a pre-existing symlink is refused and the
    final mode is 0600 regardless of umask or an existing file.
    """
    validate_bearer_token(token)
    text = json.dumps({TOKEN_FILE_KEY: token}, sort_keys=True, indent=2) + "\n"
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(path, flags, 0o600)
    try:
        os.fchmod(descriptor, 0o600)
        os.write(descriptor, text.encode("utf-8"))
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def read_token_file(path: str | os.PathLike[str]) -> str:
    """Read the canonical token file strictly and return the RAW token.

    The file must be a private regular file (0600/0400, no symlink/FIFO)
    containing a bounded JSON object with exactly one non-empty string
    `access_token`. A raw legacy token or any malformed shape is refused with a
    message that never echoes the value.
    """
    target = Path(path)
    # lstat FIRST: refusing a symlink/FIFO here avoids blocking on a FIFO open
    # and keeps the refusal independent of O_NOFOLLOW availability.
    try:
        stat_metadata = target.lstat()
    except FileNotFoundError:
        raise
    except OSError:
        raise PermissionError("token path cannot be inspected") from None
    if stat.S_ISLNK(stat_metadata.st_mode) or not stat.S_ISREG(stat_metadata.st_mode):
        raise PermissionError(
            "token path must be a regular file, not a symlink/FIFO")
    # O_NOFOLLOW + O_NONBLOCK defends against a swap between lstat and open; the
    # fstat below re-checks the real file type.
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK
    try:
        descriptor = os.open(target, flags)
    except FileNotFoundError:
        raise
    except OSError:
        # ELOOP (symlink swapped in) and any other open failure are refused.
        raise PermissionError(
            "token path must be a regular file, not a symlink/FIFO") from None
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise PermissionError(
                "token path must be a regular file, not a symlink/FIFO")
        if metadata.st_mode & 0o077:
            raise PermissionError("token file must not be group/world accessible")
        if metadata.st_size > MAX_TOKEN_FILE_BYTES:
            raise TokenFileError(
                f"token file is larger than {MAX_TOKEN_FILE_BYTES} bytes")
        chunks = []
        remaining = MAX_TOKEN_FILE_BYTES + 1
        while remaining > 0:
            chunk = os.read(descriptor, min(remaining, 65536))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
    finally:
        os.close(descriptor)
    if len(data) > MAX_TOKEN_FILE_BYTES:
        raise TokenFileError(
            f"token file is larger than {MAX_TOKEN_FILE_BYTES} bytes")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        raise TokenFileError("token file is not valid UTF-8") from None
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        # The old buggy writer produced a raw token; a raw token is not JSON.
        raise TokenFileError(
            "legacy or malformed token file (expected JSON "
            '{"access_token": ...}); re-run login to rewrite it'
        ) from None
    if not isinstance(payload, dict):
        raise TokenFileError("token file must be a JSON object")
    if set(payload) != {TOKEN_FILE_KEY}:
        raise TokenFileError(
            f"token file must contain exactly the {TOKEN_FILE_KEY!r} key")
    token = payload[TOKEN_FILE_KEY]
    if isinstance(token, bool) or not isinstance(token, str):
        raise TokenFileError("token file access_token must be a string")
    if not token:
        raise TokenFileError("token file access_token is empty")
    if len(token.encode("utf-8")) > MAX_TOKEN_BYTES:
        raise TokenFileError("token file access_token is too long")
    if not _header_safe(token):
        raise TokenFileError(
            "token file access_token contains whitespace or control characters")
    return token


def write_private_json(path: str | os.PathLike[str], payload) -> None:
    """Write an artifact 0600 (it may contain ids, never secrets)."""
    text = json.dumps(payload, sort_keys=True, indent=2) + "\n"
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())


AUDIT_ROW_LIMIT = 200


def read_audit(db_path: str | os.PathLike[str], actor_id: str) -> dict:
    """Read-only audit rows for one JWT actor id. Never mutates the database."""
    if not isinstance(actor_id, str) or not actor_id:
        raise ValueError("actor_id must be the non-empty JWT subject")
    path = Path(db_path)
    if not path.is_file():
        raise FileNotFoundError(f"database not found: {path}")
    connection = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    connection.row_factory = sqlite3.Row
    try:
        rows = [
            {
                "action": row["action"],
                "actor_kind": row["actor_kind"],
                "actor_id": row["actor_id"],
                "success": row["success"],
            }
            for row in connection.execute(
                "SELECT action, actor_kind, actor_id, success FROM audit "
                "WHERE actor_id=? AND action LIKE 'mirror.%' ORDER BY id LIMIT ?",
                (actor_id, AUDIT_ROW_LIMIT),
            )
        ]
    finally:
        connection.close()
    return {"actor_id": actor_id, "count": len(rows), "rows": rows,
            "limit": AUDIT_ROW_LIMIT}


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)

    login = sub.add_parser("login")
    login.add_argument("--base", required=True)
    login.add_argument("--origin", required=True)
    login.add_argument("--user", required=True)
    login.add_argument("--token-out", required=True)

    dest = sub.add_parser("dest-create")
    dest.add_argument("--base", required=True)
    dest.add_argument("--origin", required=True)
    dest.add_argument("--token-file", required=True)
    dest.add_argument("--archive-id", required=True)
    dest.add_argument("--name", default="M1 lab managed archive")
    dest.add_argument("--out", required=True)

    policy = sub.add_parser("policy-create")
    policy.add_argument("--base", required=True)
    policy.add_argument("--origin", required=True)
    policy.add_argument("--token-file", required=True)
    policy.add_argument("--case", required=True)
    policy.add_argument("--destination-id", required=True)
    policy.add_argument("--out", required=True)

    toggle = sub.add_parser("toggle")
    toggle.add_argument("--base", required=True)
    toggle.add_argument("--origin", required=True)
    toggle.add_argument("--token-file", required=True)
    toggle.add_argument("--policy-id", required=True)
    toggle.add_argument("--expected-revision", type=int, required=True)
    toggle.add_argument("--enabled", action="store_true")
    toggle.add_argument("--out", required=True)

    for name in ("status", "guard-status", "history"):
        read = sub.add_parser(name)
        read.add_argument("--base", required=True)
        read.add_argument("--origin", required=True)
        read.add_argument("--token-file", required=True)
        read.add_argument("--out", required=True)

    wait = sub.add_parser("wait-applied")
    wait.add_argument("--base", required=True)
    wait.add_argument("--origin", required=True)
    wait.add_argument("--token-file", required=True)
    wait.add_argument("--timeout", type=float, default=15.0)
    wait.add_argument("--require-enabled", action="store_true")
    wait.add_argument("--out", required=True)

    me = sub.add_parser("me")
    me.add_argument("--base", required=True)
    me.add_argument("--origin", required=True)
    me.add_argument("--token-file", required=True)
    me.add_argument("--out", required=True)

    audit = sub.add_parser("audit")
    audit.add_argument("--db", required=True)
    audit.add_argument("--actor-id", required=True)
    audit.add_argument("--out", required=True)

    ready = sub.add_parser("wait-mirror-ready")
    ready.add_argument("--base", required=True)
    ready.add_argument("--origin", required=True)
    ready.add_argument("--token-file", required=True)
    ready.add_argument("--expect-enabled", action="store_true")
    ready.add_argument("--expect-disabled", action="store_true")
    ready.add_argument("--expect-revision", type=int, default=None)
    ready.add_argument("--expect-instance-id", default=None)
    ready.add_argument("--timeout", type=float, default=15.0)
    ready.add_argument("--interval", type=float, default=0.25)
    ready.add_argument("--out", required=True)

    sanitize = sub.add_parser("sanitize-evidence")
    sanitize.add_argument("--root", required=True)
    sanitize.add_argument("--out", default="")

    args = parser.parse_args(argv)

    try:
        if args.mode == "audit":
            write_private_json(args.out, read_audit(args.db, args.actor_id))
            return 0
        if args.mode == "sanitize-evidence":
            result = sanitize_evidence_tree(args.root)
            if args.out:
                write_private_json(args.out, result)
            else:
                sys.stdout.write(json.dumps(result, sort_keys=True, indent=2) + "\n")
            if not result["ok"]:
                # Fail closed: the evidence may still contain a secret.
                categories = sorted({item["category"] for item in result["errors"]})
                print(f"mirror_api: sanitize_incomplete: {len(result['errors'])} "
                      f"item(s) could not be sanitised ({', '.join(categories)})",
                      file=sys.stderr)
                return 3
            return 0
        if args.mode == "login":
            password = sys.stdin.readline().rstrip("\n")
            if not password:
                print("login requires the password on stdin", file=sys.stderr)
                return 2
            client = MirrorApi(UrllibTransport(args.base), origin=args.origin)
            token = client.login(args.user, password)
            write_token_file(args.token_out, token)
            return 0

        client = MirrorApi(UrllibTransport(args.base), origin=args.origin)
        token = read_token_file(args.token_file)

        if args.mode == "dest-create":
            write_private_json(
                args.out, client.create_destination(
                    token, destination_body(args.name, args.archive_id)
                )
            )
            return 0
        if args.mode == "policy-create":
            spec = case_spec(args.case)
            write_private_json(
                args.out,
                client.create_policy(
                    token,
                    policy_body(
                        name=f"M1 {spec['name']} metadata",
                        service_id=spec["service"],
                        transport=spec["transport"],
                        port=spec["port"],
                        destination_id=args.destination_id,
                        limits=dict(DEFAULT_LIMITS),
                    ),
                ),
            )
            return 0
        if args.mode == "toggle":
            write_private_json(
                args.out,
                client.toggle(token, args.policy_id, args.enabled,
                              args.expected_revision),
            )
            return 0
        if args.mode == "me":
            write_private_json(args.out, client.me(token))
            return 0
        if args.mode == "status":
            write_private_json(args.out, client.status(token))
            return 0
        if args.mode == "guard-status":
            write_private_json(args.out, client.guard_status(token))
            return 0
        if args.mode == "history":
            write_private_json(args.out, client.history(token))
            return 0
        if args.mode == "wait-mirror-ready":
            if args.expect_enabled == args.expect_disabled:
                print("wait-mirror-ready needs exactly one of "
                      "--expect-enabled/--expect-disabled", file=sys.stderr)
                return 2
            if not 0 <= args.timeout <= 120 or not 0 <= args.interval <= 5:
                print("wait-mirror-ready timeout/interval out of bounds",
                      file=sys.stderr)
                return 2
            result = wait_for_mirror_ready(
                client, token,
                expect_enabled=args.expect_enabled,
                expect_revision=args.expect_revision,
                expect_instance_id=args.expect_instance_id,
                timeout=args.timeout, interval=args.interval,
            )
            write_private_json(args.out, result)
            if not result["ready"]:
                print(f"mirror_api: backend not ready: {result['detail']} "
                      f"after {result['waited_seconds']}s "
                      f"({result['samples']} samples)", file=sys.stderr)
                return 3
            return 0
        if args.mode == "wait-applied":
            result = wait_for_applied(
                client, token, timeout=args.timeout,
                require_enabled=args.require_enabled,
            )
            write_private_json(args.out, result)
            return 0 if result["applied"] else 3
    except (ApiError, OSError, ValueError, PermissionError) as error:
        # Never print the raw exception: it may embed the bearer token or an
        # untrusted response value. `describe_error` is secret-scrubbed.
        print(f"mirror_api: {describe_error(error)}", file=sys.stderr)
        return exit_code_for_error(error)
    except Exception as error:  # noqa: BLE001 - final fail-closed boundary
        # Any unanticipated exception type (including one whose __str__ leaks or
        # raises) must never produce a traceback or its args. KeyboardInterrupt
        # and SystemExit are BaseException and stay uncaught on purpose.
        print(f"mirror_api: {safe_error_category(error)}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
