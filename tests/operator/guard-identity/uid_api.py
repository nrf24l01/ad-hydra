#!/usr/bin/env python3
"""Bounded Core HTTP client for the distinct-UID lab.

Only the existing authenticated Core API is used: ``/api/v1/auth/login``,
``/api/v1/auth/me``, ``/api/v1/users``, ``/api/v1/audit`` and
``/api/v1/system/guard``.  No endpoint is invented and no raw Guard gRPC call is
made here.  The access token stays inside this process: it is never printed,
written to a file, put in argv or put in the environment.  The process scans the
evidence tree and its own ``/proc`` for the exact token and reports only the
paths where a hit was found.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

import uid_probe


class ApiError(RuntimeError):
    pass


def _request(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: float = 5.0,
) -> tuple[int, dict[str, str], bytes]:
    request = urllib.request.Request(url, data=body, method=method)
    for key, value in (headers or {}).items():
        request.add_header(key, value)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, dict(response.headers), response.read()
    except urllib.error.HTTPError as error:
        return error.code, dict(error.headers), error.read()
    except urllib.error.URLError as error:
        raise ApiError(f"request failed: {error.reason}") from error


def _json(body: bytes) -> object:
    if not body:
        return None
    return json.loads(body.decode("utf-8"))


def login(url: str, origin: str, username: str, password: str) -> dict:
    payload = json.dumps({"username": username, "password": password}).encode()
    status, _headers, body = _request(
        f"{url}/api/v1/auth/login",
        method="POST",
        headers={"Content-Type": "application/json", "Origin": origin},
        body=payload,
    )
    if status != 200:
        raise ApiError(f"login returned HTTP {status}")
    data = _json(body)
    if not isinstance(data, dict) or not data.get("access_token"):
        raise ApiError("login response did not carry an access token")
    return data


def authenticated_get(url: str, path: str, token: str) -> tuple[int, object]:
    status, _headers, body = _request(
        f"{url}{path}", headers={"Authorization": f"Bearer {token}"}
    )
    return status, _json(body) if body else None


def parse_actor(value: object) -> dict | None:
    if not isinstance(value, dict):
        return None
    actor_id = value.get("id")
    kind = value.get("kind")
    if not isinstance(actor_id, str) or not actor_id:
        return None
    return {"id": actor_id, "kind": str(kind or "")}


def parse_guard(value: object) -> dict | None:
    if not isinstance(value, dict):
        return None
    capture = value.get("capture")
    return {
        "connected": value.get("connected"),
        "installed": value.get("installed"),
        "instance_id": value.get("instance_id"),
        "epoch_id": value.get("epoch_id"),
        "desired_revision": value.get("desired_revision"),
        "applied_revision": value.get("applied_revision"),
        "kernel_available": value.get("kernel_available"),
        "supported_inspection_modes": value.get("supported_inspection_modes"),
        "active_flows": value.get("active_flows"),
        "rejected_flows": value.get("rejected_flows"),
        "dropped_telemetry_events": value.get("dropped_telemetry_events"),
        "mirror_enabled": value.get("mirror_enabled"),
        "capture": capture if isinstance(capture, dict) else None,
    }


def parse_audit(value: object) -> list[dict]:
    if not isinstance(value, list):
        return []
    out: list[dict] = []
    for item in value:
        if not isinstance(item, dict):
            continue
        out.append(
            {
                "id": item.get("id"),
                "actor_kind": item.get("actor_kind"),
                "actor_id": item.get("actor_id"),
                "action": item.get("action"),
                "target": item.get("target"),
                "success": item.get("success"),
            }
        )
    return out


def scan_token(token: str, paths: list[str], pid: int) -> dict:
    hits = uid_probe.scan_paths(token, paths)
    proc = uid_probe.scan_proc(token, pid)
    return {
        "token_sha256": hashlib.sha256(token.encode()).hexdigest(),
        "file_hits": hits,
        "proc_argv": proc.get("argv", False),
        "proc_env": proc.get("env", False),
        "found": bool(hits) or proc.get("argv", False) or proc.get("env", False),
    }


def session(
    url: str,
    origin: str,
    username: str,
    password: str,
    *,
    scan_paths: list[str] | None = None,
) -> dict:
    tokens = login(url, origin, username, password)
    token = tokens["access_token"]
    result: dict = {"ok": False, "steps": {}}
    try:
        status, me = authenticated_get(url, "/api/v1/auth/me", token)
        result["steps"]["me"] = status
        result["actor"] = parse_actor(me) if status == 200 else None

        status, users = authenticated_get(url, "/api/v1/users", token)
        result["steps"]["users"] = status
        result["users_count"] = len(users) if status == 200 and isinstance(users, list) else None

        status, guard = authenticated_get(url, "/api/v1/system/guard", token)
        result["steps"]["guard"] = status
        result["guard"] = parse_guard(guard) if status == 200 else None

        status, audit = authenticated_get(url, "/api/v1/audit?after=0", token)
        result["steps"]["audit"] = status
        result["audit"] = parse_audit(audit) if status == 200 else []

        status, _unauth = authenticated_get(url, "/api/v1/users", "")
        result["steps"]["unauth_users"] = status
        result["unauth_status"] = status

        result["token_scan"] = scan_token(
            token, scan_paths or [], __import__("os").getpid()
        )
        result["ok"] = (
            result.get("actor") is not None
            and result.get("steps", {}).get("users") == 200
            and result.get("steps", {}).get("guard") == 200
            and result.get("steps", {}).get("audit") == 200
            and result.get("unauth_status") == 401
            and not result["token_scan"]["found"]
        )
    finally:
        # Drop the token reference before returning; it was never persisted.
        del token, tokens
    return result


def guard_only(url: str, origin: str, username: str, password: str) -> dict:
    tokens = login(url, origin, username, password)
    token = tokens["access_token"]
    try:
        status, me = authenticated_get(url, "/api/v1/auth/me", token)
        actor = parse_actor(me) if status == 200 else None
        status, guard = authenticated_get(url, "/api/v1/system/guard", token)
        return {
            "ok": status == 200 and isinstance(guard, dict),
            "actor": actor,
            "guard": parse_guard(guard) if status == 200 else None,
            "status": status,
        }
    finally:
        del token, tokens


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    for name in ("session", "guard"):
        command = sub.add_parser(name)
        command.add_argument("--url", required=True)
        command.add_argument("--origin", required=True)
        command.add_argument("--username", required=True)
        command.add_argument("--out", required=True)
        if name == "session":
            command.add_argument("--scan-path", action="append", default=[])

    args = parser.parse_args(argv)
    # The password is read from stdin only.  It never enters argv or the env.
    password = sys.stdin.readline().rstrip("\n")
    if not password:
        print("uid_api: password must be supplied on stdin", file=sys.stderr)
        return 2
    try:
        if args.command == "session":
            data = session(
                args.url, args.origin, args.username, password,
                scan_paths=args.scan_path,
            )
        else:
            data = guard_only(args.url, args.origin, args.username, password)
    except ApiError as error:
        print(f"uid_api: {error}", file=sys.stderr)
        return 1
    Path(args.out).write_text(json.dumps(data, sort_keys=True, indent=2) + "\n",
                              encoding="utf-8")
    return 0 if data.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
