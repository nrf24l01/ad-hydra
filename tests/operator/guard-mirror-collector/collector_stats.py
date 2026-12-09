#!/usr/bin/env python3
"""Freshness measurement for the collector fixture's stats snapshot.

The fixture opens its stats file **once** as root before the privilege drop and
writes every snapshot through that inherited descriptor (that is what makes
post-drop writes possible). The path therefore has to stay the *same inode* for
the whole case — a driver must never unlink, rename or replace it, because the
fixture's writes would land in the unlinked inode and the path would never
reappear.

Freshness is consequently proven by two independent, producer-emitted signals
instead of "the path exists and is non-empty":

* ``stats_snapshot_generation`` — a monotonic integer the fixture increments on
  **every** flush (requested, periodic or final), written *before* the bytes;
* ``stats_observed_ns`` — the fixture's own wall clock captured for that flush.

The driver measures the file *before* requesting (inode, size, mtime_ns and the
generation currently serialized), sends the request, and then requires the same
inode to hold **complete** JSON with a **strictly greater** generation and
``stats_observed_ns >= request_ns``. Size and mtime are recorded as diagnostics
and as the swap/torn-write guard, never as the freshness criterion: a
same-length payload or a coarse timestamp must still be accepted on the
generation alone.

Pure: no socket, no signal, no subprocess. The CLI is driven by the shell helper.
"""

from __future__ import annotations

import argparse
import json
import os
import stat as stat_module
import sys
import time
from pathlib import Path

BEFORE_SCHEMA = "guard-mirror-collector-stats-before-v1"
RESULT_SCHEMA = "guard-mirror-collector-stats-fresh-v1"
GENERATION_FIELD = "stats_snapshot_generation"
OBSERVED_FIELD = "stats_observed_ns"


def _default_stat(path: str):
    try:
        info = os.stat(path)
    except FileNotFoundError:
        return None
    except OSError:
        return None
    if not stat_module.S_ISREG(info.st_mode):
        return None
    return {
        "inode": info.st_ino,
        "device": info.st_dev,
        "size": info.st_size,
        "mtime_ns": info.st_mtime_ns,
    }


def _default_read(path: str) -> str | None:
    try:
        with open(path, "rb") as handle:
            return handle.read(1 << 20).decode("utf-8", "replace")
    except OSError:
        return None


def parse_payload(text: str | None) -> dict | None:
    """Return the payload only when `text` is a *complete* JSON object.

    A torn write (a prefix of the document) fails `json.loads` and is treated as
    "no payload yet", so a poll can never accept it.
    """
    if not isinstance(text, str) or not text.strip():
        return None
    try:
        value = json.loads(text)
    except (ValueError, TypeError):
        return None
    return value if isinstance(value, dict) else None


def _generation(payload: dict | None) -> int | None:
    if not isinstance(payload, dict):
        return None
    value = payload.get(GENERATION_FIELD)
    return value if type(value) is int else None


def measure(path: str, *, stat=_default_stat, read=_default_read,
            clock_ns=time.time_ns) -> dict:
    """Record the pre-request state of the stats path.

    ``request_ns`` is the wall clock of *this* measurement; the caller signals
    immediately after, so any flush the fixture performs in response has
    ``stats_observed_ns >= request_ns``.
    """
    info = stat(path)
    payload = parse_payload(read(path)) if info is not None else None
    return {
        "schema": BEFORE_SCHEMA,
        "path": path,
        "exists": info is not None,
        "inode": info["inode"] if info else None,
        "device": info["device"] if info else None,
        "size": info["size"] if info else None,
        "mtime_ns": info["mtime_ns"] if info else None,
        "generation": _generation(payload),
        "request_ns": int(clock_ns()),
    }


def check_fresh(
    before: dict,
    *,
    text: str | None,
    info: dict | None,
    expect_process_uid: int | None = None,
) -> tuple[bool, str, dict | None]:
    """Decide whether the current file content is a fresh snapshot."""
    if info is None:
        return False, "path_missing", None
    if before.get("inode") is not None and info["inode"] != before["inode"]:
        return False, "inode_changed", None
    if before.get("device") is not None and info["device"] != before["device"]:
        return False, "device_changed", None
    payload = parse_payload(text)
    if payload is None:
        return False, "incomplete_json", None
    generation = _generation(payload)
    if generation is None:
        return False, "generation_missing", None
    prior = before.get("generation")
    prior = prior if type(prior) is int else 0
    if generation <= prior:
        return False, "generation_not_advanced", None
    observed = payload.get(OBSERVED_FIELD)
    if type(observed) is not int:
        return False, "observed_time_missing", None
    if observed < int(before.get("request_ns") or 0):
        return False, "observed_before_request", None
    if expect_process_uid is not None:
        uid = payload.get("process_uid")
        if uid != expect_process_uid:
            return False, "process_uid_mismatch", None
    return True, "fresh", payload


def wait_fresh(
    path: str,
    before: dict,
    *,
    timeout: float,
    interval: float = 0.1,
    expect_process_uid: int | None = None,
    stat=_default_stat,
    read=_default_read,
    clock=time.monotonic,
    sleep=time.sleep,
) -> tuple[bool, str, dict | None]:
    """Poll until a fresh, complete, same-inode snapshot appears.

    Returns ``(ok, reason, payload)``; never raises and never falls back to a
    previous snapshot.
    """
    if timeout <= 0:
        raise ValueError("timeout must be positive")
    deadline = clock() + timeout
    last_reason = "not_polled"
    while True:
        info = stat(path)
        text = read(path) if info is not None else None
        ok, reason, payload = check_fresh(
            before,
            text=text,
            info=info,
            expect_process_uid=expect_process_uid,
        )
        if ok:
            return True, reason, payload
        last_reason = reason
        if clock() >= deadline:
            return False, f"timeout:{last_reason}", None
        sleep(interval)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)

    before_parser = sub.add_parser("before")
    before_parser.add_argument("--path", required=True)

    wait_parser = sub.add_parser("wait")
    wait_parser.add_argument("--path", required=True)
    wait_parser.add_argument("--before", required=True,
                             help="the JSON object printed by `before`")
    wait_parser.add_argument("--timeout", type=float, default=5.0)
    wait_parser.add_argument("--interval", type=float, default=0.1)
    wait_parser.add_argument("--expect-process-uid", type=int, default=None)

    args = parser.parse_args(argv)
    if args.mode == "before":
        print(json.dumps(measure(args.path), sort_keys=True))
        return 0

    try:
        before = json.loads(args.before)
    except (ValueError, TypeError):
        print(json.dumps({"schema": RESULT_SCHEMA, "ok": False,
                          "reason": "invalid_before_json"}, sort_keys=True))
        return 2
    if not isinstance(before, dict):
        print(json.dumps({"schema": RESULT_SCHEMA, "ok": False,
                          "reason": "invalid_before_json"}, sort_keys=True))
        return 2
    ok, reason, payload = wait_fresh(
        args.path,
        before,
        timeout=args.timeout,
        interval=args.interval,
        expect_process_uid=args.expect_process_uid,
    )
    result = {
        "schema": RESULT_SCHEMA,
        "ok": ok,
        "reason": reason,
        "path": args.path,
        "prior_generation": before.get("generation"),
        "generation": _generation(payload),
        "observed_ns": (payload or {}).get(OBSERVED_FIELD),
        "request_ns": before.get("request_ns"),
    }
    print(json.dumps(result, sort_keys=True))
    return 0 if ok else 3


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))