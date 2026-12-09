#!/usr/bin/env python3
"""Focused Core-HTTP helpers for the M2 approved-collector gate.

The M1 ``mirror_api`` module is reused read-only for the transport, token
handling, redaction, sanitizer and bounded status/readiness polls. This module
adds only the collector-specific request bodies and the negative API probes:

* ``approved_collector`` destination body (``DestinationInput``)
* metadata-only collector policy body (``PolicyInput``)
* an unauthenticated status probe (401 expected)
* an unapproved-collector probe (the actual product rejects at policy-enable
  with ``collector_not_approved``; a destination alone is syntactically valid)

No product endpoint is invented. No token, password or response body is
printed. The module is pure until the CLI's transport is used; the tests drive
it through an in-memory fake transport.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
_M1_DIR = HERE.parent / "guard-mirror"
for path in (HERE, _M1_DIR):
    if str(path) not in sys.path:
        sys.path.insert(0, str(path))

import collector_config  # noqa: E402
import mirror_api  # noqa: E402  (read-only M1 HTTP/token/sanitizer module)

POLICY_LIMITS = dict(collector_config.POLICY_LIMITS)
_DIRECTIONS = ("client_to_server", "server_to_client")
_TRANSPORTS = ("tcp", "udp")
_CAPTURE_LEVELS = ("metadata_only", "preview", "full_frame")
_MAX_NAME = 200
_MAX_ID = 128

ApiError = mirror_api.ApiError
MirrorApi = mirror_api.MirrorApi
UrllibTransport = mirror_api.UrllibTransport


def _check_name(value: str) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= _MAX_NAME:
        raise ValueError(f"name must be 1..={_MAX_NAME} characters")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        raise ValueError("name must not contain control characters")
    return value


def _check_id(value: str, what: str) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= _MAX_ID:
        raise ValueError(f"{what} must be 1..={_MAX_ID} characters")
    if not all(char.isascii() and (char.isalnum() or char in "-_.") for char in value):
        raise ValueError(f"{what} must be ASCII alphanumeric/._-")
    return value


def _check_port(value: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= 65535:
        raise ValueError("port must be 1..=65535")
    return value


def approved_collector_destination_body(
    name: str, collector_id: str, *, enabled: bool = True
) -> dict:
    _check_name(name)
    _check_id(collector_id, "collector_id")
    # Exactly DestinationInput: name, kind{kind,collector_id}, enabled. A
    # collector destination never carries an archive id or a credential here.
    return {
        "name": name,
        "kind": {"kind": "approved_collector", "collector_id": collector_id},
        "enabled": bool(enabled),
    }


def collector_policy_body(
    *,
    name: str,
    service_id: str,
    transport: str,
    port: int,
    destination_id: str,
    limits: dict | None = None,
    enabled: bool = False,
    directions: tuple[str, ...] = _DIRECTIONS,
    capture_level: str = "metadata_only",
    redaction: str = "metadata_only",
    expected_revision: int = 0,
) -> dict:
    _check_name(name)
    _check_id(service_id, "service_id")
    _check_id(destination_id, "destination_id")
    if transport not in _TRANSPORTS:
        raise ValueError(f"transport must be one of {_TRANSPORTS}")
    _check_port(port)
    if capture_level not in _CAPTURE_LEVELS:
        raise ValueError(f"capture_level must be one of {_CAPTURE_LEVELS}")
    if redaction != "metadata_only":
        raise ValueError("M2 collector policies are metadata-only")
    selected = dict(POLICY_LIMITS if limits is None else limits)
    if set(selected) != set(POLICY_LIMITS):
        raise ValueError("limits fields do not match the domain shape")
    for key, value in selected.items():
        if not isinstance(value, int) or isinstance(value, bool):
            raise ValueError(f"limit {key} must be an integer")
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
        "limits": {key: int(selected[key]) for key in POLICY_LIMITS},
        "expected_revision": int(expected_revision),
    }


def create_approved_destination(
    client, token: str, *, name: str, collector_id: str
) -> dict:
    return client.create_destination(
        token, approved_collector_destination_body(name, collector_id)
    )


def create_collector_policy(
    client,
    token: str,
    *,
    name: str,
    service_id: str,
    transport: str,
    port: int,
    destination_id: str,
    enabled: bool,
) -> dict:
    return client.create_policy(
        token,
        collector_policy_body(
            name=name,
            service_id=service_id,
            transport=transport,
            port=port,
            destination_id=destination_id,
            enabled=enabled,
        ),
    )


def negative_approved(
    client,
    token: str,
    *,
    collector_id: str,
    service_id: str,
    transport: str,
    port: int,
    name: str = "M2 approved collector",
) -> dict:
    destination = create_approved_destination(
        client, token, name=name, collector_id=collector_id
    )
    policy = create_collector_policy(
        client,
        token,
        name=f"{name} metadata",
        service_id=service_id,
        transport=transport,
        port=port,
        destination_id=destination["id"],
        enabled=False,
    )
    return {"destination": destination, "policy": policy}


def negative_unapproved(
    client,
    token: str,
    *,
    collector_id: str,
    service_id: str,
    transport: str,
    port: int,
    name: str = "M2 unapproved collector",
) -> dict:
    """Create an unapproved collector destination, then an enabled policy.

    The actual product validates the allowlist at **policy-enable** time, not at
    destination-create time (``service.rs::validate_policy``), so the destination
    is expected to be stored and the enabled policy is expected to be rejected
    with ``collector_not_approved``. This function records exactly what happened
    instead of inventing a destination-create rejection.
    """
    destination = create_approved_destination(
        client, token, name=name, collector_id=collector_id
    )
    result = {
        "destination_status": 200,
        "destination_id": destination.get("id"),
        "destination": destination,
        "policy_status": None,
        "policy_code": None,
        "policy_error": None,
    }
    try:
        policy = create_collector_policy(
            client,
            token,
            name=f"{name} enabled",
            service_id=service_id,
            transport=transport,
            port=port,
            destination_id=destination["id"],
            enabled=True,
        )
    except ApiError as error:
        result["policy_status"] = error.status
        result["policy_code"] = error.code
        # Never echo an untrusted server body; only the typed code is kept.
        result["policy_error"] = "rejected"
    else:
        result["policy_status"] = 200
        result["policy"] = policy
    return result


def probe_unauthenticated_status(base: str, origin: str, *, transport=None) -> dict:
    """GET /mirroring/status without a bearer token; 401 is the expected result."""
    del origin  # no Origin header on a deliberately unauthenticated probe
    transport = transport if transport is not None else UrllibTransport(base)
    status, payload = transport.request("GET", "/api/v1/mirroring/status")
    code = None
    if isinstance(payload, dict):
        error = payload.get("error")
        if isinstance(error, dict) and isinstance(error.get("code"), str):
            code = error["code"]
    return {"status": status, "code": code}


AUDIT_ROW_LIMIT = 200


def normalize_audit_success(raw):
    """Strict Core audit `success` normalization.

    The Core audit table stores `success INTEGER NOT NULL` (migrations/0001) and
    the producer writes a Rust `bool`, so a real row is the integer 1 or 0. Only
    an actual int in {0, 1} becomes a Python bool; anything else (a string "1",
    a JSON true that never came from the column, NULL) is unproven.
    Returns (success_bool_or_None, success_raw_int_or_None).
    """
    if type(raw) is int and raw in (0, 1):
        return bool(raw), raw
    return None, None


def read_audit_strict(db_path: str, actor_id: str) -> dict:
    """Read-only audit rows for one JWT subject, with strict int normalization.

    This is a collector-harness-local reader (the M1 `mirror_api.read_audit` is
    reused read-only and not modified). It opens the Core database `mode=ro`,
    reads exactly the Core column shape, and never writes.
    """
    import sqlite3

    if not isinstance(actor_id, str) or not actor_id:
        raise ValueError("actor_id must be the non-empty JWT subject")
    path = Path(db_path)
    if not path.is_file():
        raise FileNotFoundError(f"database not found: {path}")
    connection = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    connection.row_factory = sqlite3.Row
    try:
        rows = []
        for row in connection.execute(
            "SELECT action, actor_kind, actor_id, success FROM audit "
            "WHERE actor_id=? AND action LIKE 'mirror.%' ORDER BY id LIMIT ?",
            (actor_id, AUDIT_ROW_LIMIT),
        ):
            success, success_raw = normalize_audit_success(row["success"])
            rows.append(
                {
                    "action": row["action"],
                    "actor_kind": row["actor_kind"],
                    "actor_id": row["actor_id"],
                    "success": success,
                    "success_raw": success_raw,
                }
            )
    finally:
        connection.close()
    return {"actor_id": actor_id, "count": len(rows), "rows": rows,
            "limit": AUDIT_ROW_LIMIT}


def _read_token(path: str) -> str:
    return mirror_api.read_token_file(path)


def _write_json(path: str, payload) -> None:
    mirror_api.write_private_json(path, payload)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)

    dest = sub.add_parser("dest-create-collector")
    dest.add_argument("--base", required=True)
    dest.add_argument("--origin", required=True)
    dest.add_argument("--token-file", required=True)
    dest.add_argument("--collector-id", required=True)
    dest.add_argument("--name", default="M2 approved collector")
    dest.add_argument("--out", required=True)

    policy = sub.add_parser("policy-create")
    policy.add_argument("--base", required=True)
    policy.add_argument("--origin", required=True)
    policy.add_argument("--token-file", required=True)
    policy.add_argument("--service-id", required=True)
    policy.add_argument("--transport", required=True, choices=_TRANSPORTS)
    policy.add_argument("--port", type=int, required=True)
    policy.add_argument("--destination-id", required=True)
    policy.add_argument("--enabled", action="store_true")
    policy.add_argument("--name", default="M2 collector metadata")
    policy.add_argument("--out", required=True)

    unauth = sub.add_parser("negative-unauthenticated")
    unauth.add_argument("--base", required=True)
    unauth.add_argument("--origin", required=True)
    unauth.add_argument("--out", required=True)

    approved = sub.add_parser("negative-approved")
    approved.add_argument("--base", required=True)
    approved.add_argument("--origin", required=True)
    approved.add_argument("--token-file", required=True)
    approved.add_argument("--collector-id", required=True)
    approved.add_argument("--service-id", required=True)
    approved.add_argument("--transport", required=True, choices=_TRANSPORTS)
    approved.add_argument("--port", type=int, required=True)
    approved.add_argument("--out", required=True)

    unapproved = sub.add_parser("negative-unapproved")
    unapproved.add_argument("--base", required=True)
    unapproved.add_argument("--origin", required=True)
    unapproved.add_argument("--token-file", required=True)
    unapproved.add_argument("--collector-id", required=True)
    unapproved.add_argument("--service-id", required=True)
    unapproved.add_argument("--transport", required=True, choices=_TRANSPORTS)
    unapproved.add_argument("--port", type=int, required=True)
    unapproved.add_argument("--out", required=True)

    audit = sub.add_parser("audit")
    audit.add_argument("--db", required=True)
    audit.add_argument("--actor-id", required=True)
    audit.add_argument("--out", required=True)

    args = parser.parse_args(argv)
    try:
        if args.mode == "audit":
            _write_json(args.out, read_audit_strict(args.db, args.actor_id))
            return 0
        if args.mode == "negative-unauthenticated":
            result = probe_unauthenticated_status(args.base, args.origin)
            _write_json(args.out, result)
            return 0 if result["status"] == 401 else 1
        client = MirrorApi(UrllibTransport(args.base), origin=args.origin)
        token = _read_token(args.token_file)
        if args.mode == "dest-create-collector":
            _write_json(
                args.out,
                create_approved_destination(
                    client, token, name=args.name, collector_id=args.collector_id
                ),
            )
            return 0
        if args.mode == "policy-create":
            _write_json(
                args.out,
                create_collector_policy(
                    client,
                    token,
                    name=args.name,
                    service_id=args.service_id,
                    transport=args.transport,
                    port=args.port,
                    destination_id=args.destination_id,
                    enabled=args.enabled,
                ),
            )
            return 0
        if args.mode == "negative-approved":
            _write_json(
                args.out,
                negative_approved(
                    client,
                    token,
                    collector_id=args.collector_id,
                    service_id=args.service_id,
                    transport=args.transport,
                    port=args.port,
                ),
            )
            return 0
        if args.mode == "negative-unapproved":
            result = negative_unapproved(
                client,
                token,
                collector_id=args.collector_id,
                service_id=args.service_id,
                transport=args.transport,
                port=args.port,
            )
            _write_json(args.out, result)
            return (
                0
                if result["policy_status"] == 400
                and result["policy_code"] == "collector_not_approved"
                else 1
            )
    except (ApiError, OSError, ValueError, PermissionError) as error:
        print(f"collector_api: {mirror_api.describe_error(error)}", file=sys.stderr)
        return mirror_api.exit_code_for_error(error)
    except Exception as error:  # noqa: BLE001 - final fail-closed boundary
        print(f"collector_api: {mirror_api.safe_error_category(error)}", file=sys.stderr)
        return 1
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
